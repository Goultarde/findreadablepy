import io
import os
import unittest
from contextlib import redirect_stdout
from importlib.util import find_spec
from unittest.mock import Mock, patch

from findreadable import audit, main


def entry(dn="", **attrs):
    return {"type": "searchResEntry", "raw_attributes": attrs, "dn": dn}


class AuditTest(unittest.TestCase):
    def test_report_counts_names_without_values(self):
        connection = Mock()
        connection.response = [entry(schemaNamingContext=[b"CN=Schema"])]
        search = connection.extend.standard.paged_search
        search.side_effect = [
            [entry(lDAPDisplayName=[b"privateField"], searchFlags=[b"129"]),
             entry(lDAPDisplayName=[b"pwdLastSet"], searchFlags=[b"0"])],
            [entry(dn="CN=Auditor,DC=example,DC=com", PRIVATEFIELD=[], **{"privateField;range=0-*": []}, pwdLastSet=[]),
             entry(dn="CN=Computer,DC=example,DC=com", privateField=[], unknownField=[])],
        ]

        output = io.StringIO()
        with redirect_stdout(output):
            audit(connection, "OU=Audit,DC=example,DC=com")

        self.assertEqual(search.call_args.args[0], "OU=Audit,DC=example,DC=com")
        self.assertTrue(search.call_args.kwargs["types_only"])
        self.assertFalse(search.call_args_list[0].kwargs.get("types_only", False))
        self.assertIn("Entries returned: 2", output.getvalue())
        self.assertIn("  - CN=Auditor,DC=example,DC=com", output.getvalue())
        self.assertRegex(output.getvalue(), r"privateField\s+2\n")
        self.assertNotIn("pwdLastSet", output.getvalue())
        self.assertNotIn("unknownField", output.getvalue())
        self.assertNotIn("\033[", output.getvalue())


    def test_default_base_dn_comes_from_rootdse(self):
        connection = Mock()
        connection.response = [entry(
            schemaNamingContext=[b"CN=Schema"], defaultNamingContext=[b"DC=example,DC=com"],
        )]
        search = connection.extend.standard.paged_search
        search.side_effect = [[entry(lDAPDisplayName=[b"cn"])], []]

        with redirect_stdout(io.StringIO()):
            audit(connection, None)

        self.assertIn("defaultNamingContext", connection.search.call_args.kwargs["attributes"])
        self.assertEqual(search.call_args.args[0], "DC=example,DC=com")


    def test_dc_ip_pins_socket_address_without_changing_server_identity(self):
        argv = [
            "findreadable", "example.com/auditor",
            "--dc-host", "dc01.example.com", "--dc-ip", "192.0.2.10",
        ]
        with patch("sys.argv", argv), patch("findreadable.getpass", return_value="test"), \
                patch("findreadable.Connection") as bind, patch("findreadable.audit"):
            self.assertEqual(main(), 0)

        server = bind.call_args.args[0]
        self.assertEqual(server.host, "dc01.example.com")
        self.assertEqual(server.tls.sni, "dc01.example.com")
        self.assertEqual(server.candidate_addresses()[0][4], ("192.0.2.10", 636))


    @unittest.skipUnless(find_spec("gssapi"), "requires the kerberos extra")
    def test_kerberos_password_supplies_initiator_credentials_to_ldap(self):
        for account in ("example.com/auditor", "example.com/auditor:test@value:1"):
            with self.subTest(account=account):
                argv = ["findreadable", "-k", account, "--dc-host", "dc01.example.com", "--ca-file", "test.pem"]
                with (
                    patch("sys.argv", argv),
                    patch("findreadable.getpass", return_value="test") as prompt,
                    patch("gssapi.raw.acquire_cred_with_password") as acquire,
                    patch("findreadable.Tls"),
                    patch("findreadable.Server"),
                    patch("findreadable.Connection") as bind,
                    patch("findreadable.audit"),
                ):
                    self.assertEqual(main(), 0)

                principal, password = acquire.call_args.args
                self.assertEqual(str(principal), "auditor@EXAMPLE.COM")
                self.assertEqual(password, b"test@value:1" if ":" in account else b"test")
                self.assertEqual(prompt.called, ":" not in account)
                self.assertEqual(
                    bind.call_args.kwargs["sasl_credentials"], (False, None, acquire.return_value.creds),
                )
                self.assertNotIn("password", bind.call_args.kwargs)


    @unittest.skipUnless(find_spec("impacket"), "requires the kerberos extra")
    def test_kerberos_retries_ldaps_only_after_stronger_auth_required(self):
        from impacket.ldap.ldap import LDAPSessionError

        ldap, ldaps = Mock(), Mock()
        ldap.kerberosLogin.side_effect = LDAPSessionError(errorString="strongerAuthRequired")
        argv = ["findreadable", "dc01.example.com", "-k", "-d", "example.com", "-u", "auditor", "-p", "test"]
        with (
            patch("sys.argv", argv),
            patch("impacket.ldap.ldap.LDAPConnection", side_effect=[ldap, ldaps]) as connect,
            patch("findreadable.audit") as run_audit,
        ):
            self.assertEqual(main(), 0)

        self.assertEqual([call.args[0] for call in connect.call_args_list], [
            "ldap://dc01.example.com", "ldaps://dc01.example.com",
        ])
        ldaps.kerberosLogin.assert_called_once_with(
            "auditor", "test", "EXAMPLE.COM", kdcHost=None, useCache=False,
        )
        ldap.close.assert_called_once()
        ldaps.close.assert_called_once()
        self.assertIs(run_audit.call_args.args[0], ldaps)

    @unittest.skipUnless(find_spec("impacket"), "requires the kerberos extra")
    def test_kerberos_cache_search_requests_names_only(self):
        from impacket.ldap.ldapasn1 import SearchResultEntry

        def result(**attributes):
            row = SearchResultEntry()
            row["objectName"] = ""
            for index, (name, values) in enumerate(attributes.items()):
                row["attributes"][index]["type"] = name
                row["attributes"][index]["vals"].setComponents(*values)
            return row

        argv = ["findreadable", "dc01.example.com", "--use-kcache"]
        with (
            patch("sys.argv", argv),
            patch.dict(os.environ, {"KRB5CCNAME": "FILE:/tmp/test.ccache"}),
            patch("impacket.ldap.ldap.LDAPConnection") as connect,
            redirect_stdout(io.StringIO()) as output,
        ):
            connection = connect.return_value
            connection.search.side_effect = [
                [result(schemaNamingContext=[b"CN=Schema"], defaultNamingContext=[b"DC=example,DC=com"])],
                [result(lDAPDisplayName=[b"privateField"], searchFlags=[b"128"])],
                [result(privateField=[])],
            ]
            self.assertEqual(main(), 0)
            self.assertEqual(os.environ["KRB5CCNAME"], "FILE:/tmp/test.ccache")

        connect.assert_called_once_with("ldap://dc01.example.com", dstIp=None)
        self.assertTrue(connection.kerberosLogin.call_args.kwargs["useCache"])
        self.assertEqual([call.kwargs["typesOnly"] for call in connection.search.call_args_list], [
            False, False, True,
        ])
        self.assertTrue(connection.search.call_args.kwargs["searchControls"])
        self.assertIn("Confidential attribute names returned: 1", output.getvalue())


    @unittest.skipUnless(find_spec("impacket"), "requires the kerberos extra")
    def test_kerberos_discovers_domain_from_rootdse_before_bind(self):
        from impacket.ldap.ldapasn1 import SearchResultEntry

        root = SearchResultEntry()
        root["objectName"] = ""
        root["attributes"][0]["type"] = "defaultNamingContext"
        root["attributes"][0]["vals"].setComponents(b"DC=example,DC=com")
        argv = ["findreadable", "dc01.other.example", "-k", "-u", "auditor", "-p", "test"]
        with (
            patch("sys.argv", argv),
            patch("impacket.ldap.ldap.LDAPConnection") as connect,
            patch("findreadable.audit"),
        ):
            connection = connect.return_value
            connection.search.return_value = [root]
            self.assertEqual(main(), 0)

        self.assertEqual(connection.method_calls[0].kwargs["attributes"], ["defaultNamingContext"])
        connection.kerberosLogin.assert_called_once_with(
            "auditor", "test", "EXAMPLE.COM", kdcHost=None, useCache=False,
        )


    @unittest.skipUnless(find_spec("impacket"), "requires the kerberos extra")
    def test_dns_server_resolves_connection_address_without_changing_dc_name(self):
        argv = ["findreadable", "dc01.example.com", "--use-kcache", "--dns-server", "192.0.2.53"]
        with (
            patch("sys.argv", argv),
            patch("findreadable.Resolver") as resolver,
            patch("findreadable.audit_kerberos") as run_audit,
        ):
            lookup = resolver.return_value
            lookup.resolve.return_value = [Mock(address="192.0.2.10")]
            self.assertEqual(main(), 0)

        self.assertEqual(lookup.nameservers, ["192.0.2.53"])
        lookup.resolve.assert_called_once_with("dc01.example.com", "A", search=False)
        run_audit.assert_called_once_with(
            "dc01.example.com", "192.0.2.10", None, None, None, None, "192.0.2.10",
            show_accounts=True,
        )


    def test_no_show_accounts_passes_counts_only_to_audit(self):
        argv = ["findreadable", "example.com/auditor@dc01.example.com", "--no-show-accounts"]
        with (
            patch("sys.argv", argv),
            patch("findreadable.getpass", return_value="test"),
            patch("findreadable.Connection"),
            patch("findreadable.audit") as run_audit,
        ):
            self.assertEqual(main(), 0)

        self.assertFalse(run_audit.call_args.kwargs["show_accounts"])
