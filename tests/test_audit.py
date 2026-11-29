import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock

from findreadable import audit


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
