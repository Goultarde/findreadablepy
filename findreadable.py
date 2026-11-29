import argparse
import os
import re
import socket
import ssl
import sys
from collections import Counter, defaultdict
from contextlib import closing
from functools import partial
from getpass import getpass
from ipaddress import ip_address

from dns.exception import DNSException
from dns.resolver import NoAnswer, Resolver
from ldap3 import BASE, GSSAPI, NONE, SASL, SIMPLE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.dn import parse_dn

CONFIDENTIAL = 0x80


def entries(responses):
    return (entry["raw_attributes"] for entry in responses if entry["type"] == "searchResEntry")


def audit(connection, base_dn, search=None, *, show_accounts=True):
    contexts = ["schemaNamingContext"]
    if base_dn is None:
        contexts.append("defaultNamingContext")
    if search is None:
        connection.search("", "(objectClass=*)", search_scope=BASE, attributes=contexts)
        root = next(entries(connection.response), {})
        search = connection.extend.standard.paged_search
    else:
        root = next(entries(search(
            "", "(objectClass=*)", search_scope=BASE, attributes=contexts,
        )), {})
    if not root.get("schemaNamingContext"):
        raise ValueError("RootDSE did not return schemaNamingContext.")
    schema_dn = root["schemaNamingContext"][0].decode("utf-8")
    if base_dn is None:
        defaults = root.get("defaultNamingContext")
        if not defaults or not defaults[0].strip():
            raise ValueError("RootDSE did not return defaultNamingContext. Specify --base-dn.")
        base_dn = defaults[0].decode("utf-8")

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
    accounts = defaultdict(list)
    total = 0
    for entry in search(
        base_dn, "(|(objectClass=user)(objectClass=computer))", attributes=["*"],
        types_only=True, paged_size=200, paged_criticality=True,
    ):
        if entry["type"] != "searchResEntry":
            continue
        total += 1
        per_entry = {name.split(";", 1)[0].casefold() for name in entry["raw_attributes"]}
        seen.update(per_entry)
        if show_accounts:
            for key in per_entry:
                if schema.get(key, ("", 0))[1] & CONFIDENTIAL:
                    accounts[key].append(entry["dn"])

    findings = [
        (name, seen[key], accounts.get(key, ()))
        for key, (name, flags) in sorted(schema.items())
        if flags & CONFIDENTIAL and key in seen
    ]
    print(f"Entries returned: {total} | Distinct attribute names: {len(seen)}")
    print(f"Confidential attribute names returned: {len(findings)}")
    if not findings:
        return

    width = max(len(name) for name, _, _ in findings)
    width = max(width, len("ATTRIBUTE"))
    header = f"{'ATTRIBUTE':<{width}}  {'ENTRIES':>8}"
    color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    print()
    print(f"\033[1m{header}\033[0m" if color else header)
    print("-" * len(header))
    for name, count, dns in findings:
        row = f"{name:<{width}}  {count:>8}"
        print(f"\033[33m{row}\033[0m" if color else row)
        for dn in sorted(dns):
            print(f"  - {dn}")


def impacket_search(connection, base, filter_, *, attributes, paged_size=200,
                    search_scope=None, types_only=False, paged_criticality=False):
    from impacket.ldap.ldapasn1 import Scope, SearchResultEntry, SimplePagedResultsControl

    controls = [] if search_scope == BASE else [
        SimplePagedResultsControl(criticality=paged_criticality, size=paged_size),
    ]
    for result in connection.search(
        searchBase=base, searchFilter=filter_, attributes=attributes,
        scope=Scope("baseObject") if search_scope == BASE else None,
        typesOnly=types_only, searchControls=controls,
    ):
        if isinstance(result, SearchResultEntry):
            yield {
                "type": "searchResEntry",
                "dn": str(result["objectName"]),
                "raw_attributes": {
                    str(attribute["type"]): [value.asOctets() for value in attribute["vals"]]
                    for attribute in result["attributes"]
                },
            }


def audit_kerberos(host, dc_ip, base_dn, domain, username, password, kdc_host, *, show_accounts=True):
    from impacket.ldap.ldap import LDAPConnection, LDAPSessionError

    cache = os.environ.get("KRB5CCNAME")
    use_cache = username is None
    if use_cache and not cache:
        raise ValueError("Set KRB5CCNAME to the path of a Kerberos cache file.")
    if use_cache:
        os.environ["KRB5CCNAME"] = cache.removeprefix("FILE:")
    try:
        for scheme in ("ldap", "ldaps"):
            with closing(LDAPConnection(f"{scheme}://{host}", dstIp=dc_ip)) as connection:
                if username is not None and domain is None:
                    try:
                        root = next(entries(impacket_search(
                            connection, "", "(objectClass=*)", search_scope=BASE,
                            attributes=["defaultNamingContext"],
                        )), {})
                    except LDAPSessionError as error:
                        raise ValueError("Domain discovery failed. Specify -d with the Kerberos realm.") from error
                    context = root.get("defaultNamingContext")
                    if not context:
                        raise ValueError("RootDSE did not return defaultNamingContext. Specify -d.")
                    labels = parse_dn(context[0].decode("utf-8"))
                    if not all(key.casefold() == "dc" for key, _, _ in labels):
                        raise ValueError("Invalid AD domain naming context. Specify -d.")
                    domain = ".".join(label for _, label, _ in labels)
                try:
                    connection.kerberosLogin(
                        username or "", password or "", (domain or "").upper(),
                        kdcHost=kdc_host, useCache=use_cache,
                    )
                except LDAPSessionError as error:
                    if scheme == "ldap" and "strongerAuthRequired" in str(error):
                        continue
                    raise
                audit(connection, base_dn, search=partial(impacket_search, connection), show_accounts=show_accounts)
                return
    finally:
        if use_cache:
            os.environ["KRB5CCNAME"] = cache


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


def resolve_address(host, dns_server):
    try:
        return str(ip_address(host))
    except ValueError:
        resolver = Resolver(configure=False)
        resolver.nameservers = [str(dns_server)]
        for record_type in ("A", "AAAA"):
            try:
                return resolver.resolve(host, record_type, search=False)[0].address
            except NoAnswer:
                continue
        raise ValueError(f"No A or AAAA record for {host} on DNS server {dns_server}.")


def main():
    parser = argparse.ArgumentParser(description="Audit attribute names returned by Active Directory.")
    parser.add_argument("target", nargs="?", help="DC FQDN, or DOMAIN/user[@DC] for password auth")
    parser.add_argument("--dc-host", help="DC hostname used for LDAPS and Kerberos")
    parser.add_argument("--dns-server", type=ip_address, help="DNS server address for resolving the DC and KDC")
    parser.add_argument(
        "--show-accounts", action=argparse.BooleanOptionalAction, default=True,
        help="show object DNs for each finding (default: enabled)",
    )
    parser.add_argument("--dc-ip", type=ip_address, help="IPv4 or IPv6 address to connect to")
    parser.add_argument("--base-dn", help="LDAP subtree to audit (default: AD default naming context)")
    parser.add_argument("-d", "--domain", help="account domain or Kerberos realm")
    parser.add_argument("-u", "--username", help="account username")
    parser.add_argument("-p", "--password", help="account password (omit to prompt)")
    parser.add_argument("-k", action="store_true", help="use Kerberos authentication")
    parser.add_argument("--use-kcache", action="store_true", help="use the Kerberos cache selected by KRB5CCNAME")
    parser.add_argument("--ca-file", help="PEM CA bundle for validating the DC certificate")
    parser.add_argument("--kdc-host", "--kdcHost", help="KDC address for the default Kerberos transport")
    args = parser.parse_args()
    kerberos = args.k or args.use_kcache
    if args.kdc_host and (not kerberos or args.ca_file is not None):
        parser.error("--kdc-host requires Kerberos without --ca-file")
    target = args.target or ""
    inline_password = None
    account, colon, password = target.partition(":")
    if args.dc_host is not None and colon and "/" in account and "@" not in account:
        target = account
        inline_password = password
    identity, separator, host = target.rpartition("@")
    if not separator:
        if (kerberos or args.username is not None) and "/" not in target:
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
    if identity and (args.domain is not None or args.username is not None):
        parser.error("use a positional account or -d and -u")
    if inline_password is not None and args.password is not None:
        parser.error("specify the password only once")

    domain, _, username = identity.partition("/") if identity else (args.domain, "", args.username)
    password = args.password if args.password is not None else inline_password
    has_account = bool(identity) or args.domain is not None or args.username is not None
    discover_domain = domain is None and kerberos and args.ca_file is None
    if has_account and (not username or ":" in username or (not domain and not discover_domain)):
        parser.error("supply an account as DOMAIN/user or with -u and, if required, -d")
    if args.use_kcache and (has_account or password is not None):
        parser.error("--use-kcache selects the account from the cache")
    if not has_account and (not kerberos or password is not None):
        parser.error("supply an account with -d and -u or select the Kerberos cache")

    errors = (DNSException, LDAPException, OSError, ValueError, ImportError, EOFError)
    try:
        dc_ip = str(args.dc_ip) if args.dc_ip is not None else None
        kdc_host = args.kdc_host
        if args.dns_server is not None:
            dc_ip = dc_ip or resolve_address(host, args.dns_server)
            if kerberos and args.ca_file is None:
                kdc_host = resolve_address(kdc_host, args.dns_server) if kdc_host else dc_ip
        if has_account and password is None:
            password = getpass("Password: ")
        if has_account and not password:
            parser.error("the password must be nonempty")
        if kerberos and args.ca_file is None:
            from impacket.krb5.kerberosv5 import KerberosError
            from impacket.ldap.ldap import LDAPSessionError

            errors += (KerberosError, LDAPSessionError)
            audit_kerberos(
                host, dc_ip, args.base_dn, domain, username, password, kdc_host,
                show_accounts=args.show_accounts,
            )
            return 0
        if kerberos:
            from gssapi.exceptions import GSSError

            errors += (GSSError,)
            auth = {"authentication": SASL, "sasl_mechanism": GSSAPI}
        else:
            auth = {"authentication": SIMPLE, "user": f"{username}@{domain}"}

        if has_account:
            if kerberos:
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
            "tls": Tls(
                validate=ssl.CERT_REQUIRED,
                ca_certs_file=args.ca_file, sni=host,
            ),
        }
        if dc_ip is None:
            server = Server(host, **server_options)
        else:
            server = PinnedAddressServer(host, dc_ip, **server_options)
        with Connection(
            server, auto_referrals=False, auto_range=False, return_empty_attributes=False,
            raise_exceptions=True, read_only=True, receive_timeout=30, **auth,
        ) as connection:
            audit(connection, args.base_dn, show_accounts=args.show_accounts)
    except errors as error:
        print(f"findreadable: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
