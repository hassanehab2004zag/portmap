import csv
import io
import json
import unittest

from portmap.model import Finding, PortRow
from portmap.render import (
    render_csv,
    render_findings_table,
    render_json,
    render_markdown_report,
    render_port_table,
    text_table,
)

ROWS = [
    PortRow(
        port="Gi1/0/12",
        status="connected",
        vlan="10",
        name="PC-Lab-1",
        mac="001a.2b3c.4d5e",
        ip="10.20.10.25",
        vendor="Cisco",
        mac_count=1,
    ),
    PortRow(port="Gi1/0/15", status="notconnect", vlan="10", name="spare"),
]

FINDINGS = [
    Finding(code="duplicate-mac", severity="high", message="001a.2b3c.4d5e is on two ports", port="Gi1/0/12"),
    Finding(code="idle-ports", severity="low", message="1 port is not connected", port="Gi1/0/15"),
]


class TextTableTests(unittest.TestCase):
    def test_columns_are_aligned(self):
        table = text_table(["PORT", "IP"], [["Gi1/0/12", "10.20.10.25"], ["Gi1/0/1", "-"]])
        lines = table.splitlines()
        self.assertEqual(len(lines), 4)
        # the IP header and both IP cells must start in the same column
        self.assertEqual(lines[0].index("IP"), lines[2].index("10.20.10.25"))
        self.assertEqual(lines[0].index("IP"), lines[3].index("-"))

    def test_missing_values_show_a_dash(self):
        table = render_port_table(ROWS)
        self.assertIn("Gi1/0/15", table)
        self.assertIn("-", table)


class CsvTests(unittest.TestCase):
    def test_header_and_rows(self):
        parsed = list(csv.reader(io.StringIO(render_csv(ROWS))))
        self.assertEqual(parsed[0][0], "port")
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[1][3], "001a.2b3c.4d5e")


class JsonTests(unittest.TestCase):
    def test_structure(self):
        payload = json.loads(render_json("SW1", ROWS, FINDINGS))
        self.assertEqual(payload["switch"], "SW1")
        self.assertEqual(payload["ports"][0]["port"], "Gi1/0/12")
        self.assertEqual(payload["ports"][1]["mac"], None)
        self.assertEqual(payload["findings"][0]["code"], "duplicate-mac")


class FindingsTests(unittest.TestCase):
    def test_table_marks_severity(self):
        text = render_findings_table(FINDINGS)
        self.assertIn("[HIGH] duplicate-mac", text)

    def test_empty(self):
        self.assertEqual(render_findings_table([]), "No findings.")


class MarkdownTests(unittest.TestCase):
    def test_report_sections(self):
        counts = {"high": 1, "medium": 0, "low": 1, "info": 0}
        report = render_markdown_report("SW1", ROWS, FINDINGS, counts)
        self.assertIn("# Port map: SW1", report)
        self.assertIn("## Summary", report)
        self.assertIn("## Ports", report)
        self.assertIn("## Findings", report)
        self.assertIn("| High findings | 1 |", report)
        self.assertIn("001a.2b3c.4d5e", report)
        self.assertIn("### High", report)


if __name__ == "__main__":
    unittest.main()
