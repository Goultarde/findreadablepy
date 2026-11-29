import io
import ssl
import unittest
from contextlib import redirect_stdout
from importlib.util import find_spec
from unittest.mock import Mock, patch

from findreadable import audit, main


def entry(**attrs):
    return {"type": "searchResEntry", "raw_attributes": attrs}


class AuditTest(unittest.TestCase):
    def test_report_counts_names_without_values(self):
        connection = Mock()
        connection.response = [entry(schemaNamingContext=[b"CN=Schema"])]
        search = connection.extend.standard.paged_search
        search.side_effect = [
            [entry(lDAPDisplayName=[b"privateField"], searchFlags=[b"129"]),
             entry(lDAPDisplayName=[b"pwdLastSet"], searchFlags=[b"0"])],
            [entry(PRIVATEFIELD=[], **{"privateField;range=0-*": []}, pwdLastSet=[]),
             entry(privateField=[], unknownField=[])],
        ]

        output = io.StringIO()
        with redirect_stdout(output):
            audit(connection, "OU=Audit,DC=example,DC=com")

        self.assertEqual(search.call_args.args[0], "OU=Audit,DC=example,DC=com")
        self.assertTrue(search.call_args.kwargs["types_only"])
        self.assertFalse(search.call_args_list[0].kwargs.get("types_only", False))
        self.assertIn("Entries returned: 2", output.getvalue())
        self.assertRegex(output.getvalue(), r"privateField\s+2  confidential flag set")
        self.assertRegex(output.getvalue(), r"pwdLastSet\s+1  sensitive name match")
        self.assertRegex(output.getvalue(), r"unknownField\s+1  schema definition unavailable")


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
                argv = ["findreadable", "-k", account, "--dc-host", "dc01.example.com"]
                with (
                    patch("sys.argv", argv),
                    patch("findreadable.getpass", return_value="test") as prompt,
                    patch("gssapi.raw.acquire_cred_with_password") as acquire,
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


    @unittest.skipUnless(find_spec("gssapi"), "requires the kerberos extra")
    def test_netexec_style_kerberos_options_select_password_or_cache(self):
        for options in (["-k", "-d", "example.com", "-u", "auditor", "-p", "test"], ["--use-kcache", "--insecure"]):
            with self.subTest(options=options):
                with (
                    patch("sys.argv", ["findreadable", "dc01.example.com", *options]),
                    patch("findreadable.getpass") as prompt,
                    patch("gssapi.raw.acquire_cred_with_password") as acquire,
                    patch("findreadable.Connection") as bind,
                    patch("findreadable.audit"),
                ):
                    self.assertEqual(main(), 0)
                prompt.assert_not_called()
                self.assertEqual(
                    bind.call_args.args[0].tls.validate,
                    ssl.CERT_NONE if "--insecure" in options else ssl.CERT_REQUIRED,
                )
                if "-p" in options:
                    self.assertEqual(acquire.call_args.args[1], b"test")
                    self.assertIn("sasl_credentials", bind.call_args.kwargs)
                else:
                    acquire.assert_not_called()
                    self.assertNotIn("sasl_credentials", bind.call_args.kwargs)
