import argparse
import re
import socket
import ssl
import sys
from collections import Counter
from getpass import getpass
from ipaddress import ip_address

from ldap3 import BASE, GSSAPI, NONE, SASL, SIMPLE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

CONFIDENTIAL = 0x80
SENSITIVE_NAME = re.compile(
    r"pass|pwd|secret|key|cred|laps|dpapi|roaming|cert|crypt|token|supplemental", re.I
)


def entries(responses):
    return (entry["raw_attributes"] for entry in responses if entry["type"] == "searchResEntry")


def audit(connection, base_dn):
    contexts = ["schemaNamingContext"]
    if base_dn is None:
        contexts.append("defaultNamingContext")
    connection.search("", "(objectClass=*)", search_scope=BASE, attributes=contexts)
    root = next(entries(connection.response), {})
    if not root.get("schemaNamingContext"):
        raise ValueError("RootDSE did not return schemaNamingContext.")
    schema_dn = root["schemaNamingContext"][0].decode("utf-8")
    if base_dn is None:
        defaults = root.get("defaultNamingContext")
        if not defaults or not defaults[0].strip():
            raise ValueError("RootDSE did not return defaultNamingContext. Specify --base-dn.")
        base_dn = defaults[0].decode("utf-8")

    search = connection.extend.standard.paged_search
    schema = {}
    for attrs in entries(search(
        schema_dn, "(objectClass=attributeSchema)", attributes=["lDAPDisplayName", "searchFlags"],
        paged_size=200, paged_criticality=True,
    )):
        name = attrs["lDAPDisplayName"][0].decode("utf-8")
        schema[name.casefold()] = (name, int((attrs.get("searchFlags") or [0])[0]))
    if not schema:
        raise ValueError("The directory returned no attribute schema definitions.")

    seen = Counter()
    names = {}
    total = 0
    for attrs in entries(search(
        base_dn, "(|(objectClass=user)(objectClass=computer))", attributes=["*"],
        types_only=True, paged_size=200, paged_criticality=True,
    )):
        total += 1
        per_entry = {name.split(";", 1)[0].casefold(): name.split(";", 1)[0] for name in attrs}
        seen.update(per_entry.keys())
        names.update(per_entry)

    print(f"Entries returned: {total} | Distinct attribute names: {len(seen)}")
    print(f"{'ATTRIBUTE':<38} {'ENTRIES':>8}  FINDING")
    for key, count in sorted(seen.items()):
        name, flags = schema.get(key, (names[key], None))
        if flags is None:
            finding = "schema definition unavailable"
        elif flags & CONFIDENTIAL:
            finding = "confidential flag set"
        elif SENSITIVE_NAME.search(name):
            finding = "sensitive name match"
        else:
            continue
        print(f"{name:<38} {count:>8}  {finding}")


class PinnedAddressServer(Server):
    def __init__(self, host, dc_ip, **kwargs):
        super().__init__(host, **kwargs)
        # Keep Server.host as the identity used by both TLS and Kerberos.
        self._pinned_addresses = [
            list(address) + [None, None]
            for address in socket.getaddrinfo(
                dc_ip, self.port, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST,
            )
        ]

    @property
    def address_info(self):
        return self._pinned_addresses


def main():
    parser = argparse.ArgumentParser(description="Audit AD attribute names returned over LDAPS.")
    parser.add_argument("target", nargs="?", help="DC FQDN, or DOMAIN/user[@DC] for password auth")
    parser.add_argument("--dc-host", help="DC hostname used for LDAPS and Kerberos")
    parser.add_argument("--dc-ip", type=ip_address, help="IPv4 or IPv6 address to connect to")
    parser.add_argument("--base-dn", help="LDAP subtree to audit (default: AD default naming context)")
    parser.add_argument("-k", action="store_true", help="use Kerberos with the current cache or a supplied account")
    parser.add_argument("--ca-file", help="PEM CA bundle for validating the DC certificate")
    args = parser.parse_args()
    target = args.target or ""
    inline_password = None
    account, colon, password = target.partition(":")
    if args.dc_host is not None and colon and "/" in account and "@" not in account:
        target = account
        inline_password = password
    identity, separator, host = target.rpartition("@")
    if not separator:
        if args.k and "/" not in target:
            host = target
        else:
            identity, host = target, ""
    if args.dc_host is not None:
        if host and host.casefold() != args.dc_host.casefold():
            parser.error("target and --dc-host specify different DC hostnames")
        host = args.dc_host
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", host):
        parser.error("supply a DC hostname in target or with --dc-host")
    if args.base_dn is not None and not args.base_dn.strip():
        parser.error("--base-dn must be nonempty")
    domain, _, username = identity.partition("/")
    if (identity or not args.k) and (not domain or not username or ":" in username):
        parser.error("use DOMAIN/user[@DC], or DOMAIN/user:password with --dc-host")

    errors = (LDAPException, OSError, ValueError, ImportError, EOFError)
    try:
        if args.k:
            from gssapi.exceptions import GSSError

            errors += (GSSError,)
            auth = {"authentication": SASL, "sasl_mechanism": GSSAPI}
        else:
            auth = {"authentication": SIMPLE, "user": f"{username}@{domain}"}

        if identity:
            password = inline_password if inline_password is not None else getpass("Password: ")
            if not password:
                parser.error("the password must be nonempty")
            if args.k:
                from gssapi import MechType, Name, NameType
                from gssapi.raw import acquire_cred_with_password

                principal = Name(f"{username}@{domain.upper()}", NameType.kerberos_principal)
                credentials = acquire_cred_with_password(
                    principal, password.encode("utf-8"), mechs=[MechType.kerberos], usage="initiate",
                )
                auth["sasl_credentials"] = (False, None, credentials.creds)
            else:
                auth["password"] = password
        server_options = {
            "port": 636, "use_ssl": True, "get_info": NONE, "connect_timeout": 10,
            "tls": Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=args.ca_file, sni=host),
        }
        if args.dc_ip is None:
            server = Server(host, **server_options)
        else:
            server = PinnedAddressServer(host, str(args.dc_ip), **server_options)
        with Connection(
            server, auto_referrals=False, auto_range=False, return_empty_attributes=False,
            raise_exceptions=True, read_only=True, receive_timeout=30, **auth,
        ) as connection:
            audit(connection, args.base_dn)
    except errors as error:
        print(f"findreadable: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
