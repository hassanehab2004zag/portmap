import contextlib
import io
import json
import os
import tempfile
import unittest

from portmap.cli import main

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")
SOURCES = [
    "--mac-table",
    os.path.join(SAMPLES, "sw1_mac.txt"),
    "--interfaces",
    os.path.join(SAMPLES, "sw1_interfaces.txt"),
    "--arp",
    os.path.join(SAMPLES, "sw1_arp.txt"),
]


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as exit_error:  # argparse / load_tables
            code = exit_error.code if isinstance(exit_error.code, int) else 1
    return code, out.getvalue(), err.getvalue()


class MapCommandTests(unittest.TestCase):
    def test_map_table(self):
        code, out, _ = run(["map", "--switch", "SW1"] + SOURCES)
        self.assertEqual(code, 0)
        self.assertIn("Gi1/0/12", out)
        self.assertIn("001a.2b3c.4d5e", out)
        self.assertNotIn("CPU", out)

    def test_map_json(self):
        code, out, _ = run(["map", "--switch", "SW1", "--format", "json"] + SOURCES)
        payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(payload["switch"], "SW1")
        self.assertTrue(any(port["port"] == "Po1" for port in payload["ports"]))

    def test_map_csv(self):
        code, out, _ = run(["map", "--format", "csv"] + SOURCES)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("port,status,vlan,mac,ip"))

    def test_map_writes_a_file(self):
        with tempfile.TemporaryDirectory() as directory:
            target = os.path.join(directory, "map.csv")
            code, out, _ = run(["map", "--format", "csv", "-o", target] + SOURCES)
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            with open(target, encoding="utf-8") as handle:
                self.assertIn("Gi1/0/12", handle.read())


class AuditCommandTests(unittest.TestCase):
    def test_audit_finds_the_duplicate(self):
        code, out, _ = run(["audit"] + SOURCES)
        self.assertEqual(code, 0)
        self.assertIn("duplicate-mac", out)

    def test_audit_with_allowlist_reports_unknown_device(self):
        code, out, _ = run(
            ["audit", "--allowlist", os.path.join(SAMPLES, "sw1_devices.csv")] + SOURCES
        )
        self.assertEqual(code, 0)
        self.assertIn("18fd.74aa.bbcc", out)

    def test_fail_on_high_returns_one(self):
        code, _, _ = run(["audit", "--fail-on", "high"] + SOURCES)
        self.assertEqual(code, 1)

    def test_fail_on_high_passes_on_a_clean_switch(self):
        clean = (
            "Vlan    Mac Address       Type        Ports\n"
            "----    -----------       --------    -----\n"
            "  10    0018.fe00.aa11    DYNAMIC     Gi1/0/1\n"
        )
        interfaces = (
            "Port      Name               Status       Vlan       Duplex  Speed Type\n"
            "Gi1/0/1   PC-Only            connected    10         a-full  a-1000 10/100/1000BaseTX\n"
        )
        arp = (
            "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n"
            "Internet  10.20.10.11            12   0018.fe00.aa11  ARPA   Vlan10\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            paths = {}
            for name, text in (("mac", clean), ("int", interfaces), ("arp", arp)):
                path = os.path.join(directory, name + ".txt")
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(text)
                paths[name] = path
            code, out, _ = run(
                [
                    "audit",
                    "--fail-on",
                    "high",
                    "--mac-table",
                    paths["mac"],
                    "--interfaces",
                    paths["int"],
                    "--arp",
                    paths["arp"],
                ]
            )
        self.assertEqual(code, 0)
        self.assertNotIn("duplicate-mac", out)


class FindCommandTests(unittest.TestCase):
    def test_find_by_ip(self):
        code, out, _ = run(["find", "--ip", "10.20.10.25"] + SOURCES)
        self.assertEqual(code, 0)
        self.assertIn("Gi1/0/12", out)

    def test_find_by_mac_in_another_format(self):
        code, out, _ = run(["find", "--mac", "3C:97:0E:12:33:44"] + SOURCES)
        self.assertEqual(code, 0)
        self.assertIn("PC-Reception", out)

    def test_find_by_port(self):
        code, out, _ = run(["find", "--port", "gi1/0/6"] + SOURCES)
        self.assertEqual(code, 0)
        self.assertIn("Printer-1", out)

    def test_find_missing_returns_one(self):
        code, _, err = run(["find", "--ip", "10.99.99.99"] + SOURCES)
        self.assertEqual(code, 1)
        self.assertIn("nothing matched", err)


class ReportCommandTests(unittest.TestCase):
    def test_report_markdown(self):
        code, out, _ = run(["report", "--switch", "SW1"] + SOURCES)
        self.assertEqual(code, 0)
        self.assertIn("# Port map: SW1", out)
        self.assertIn("## Findings", out)


class BadInputTests(unittest.TestCase):
    def test_missing_file(self):
        code, _, err = run(
            [
                "map",
                "--mac-table",
                "/tmp/does-not-exist.txt",
                "--interfaces",
                "/tmp/does-not-exist.txt",
                "--arp",
                "/tmp/does-not-exist.txt",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)

    def test_mac_table_without_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            empty = os.path.join(directory, "empty.txt")
            with open(empty, "w", encoding="utf-8") as handle:
                handle.write("nothing here\n")
            code, _, err = run(
                [
                    "map",
                    "--mac-table",
                    empty,
                    "--interfaces",
                    os.path.join(SAMPLES, "sw1_interfaces.txt"),
                    "--arp",
                    os.path.join(SAMPLES, "sw1_arp.txt"),
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("no MAC entries", err)


if __name__ == "__main__":
    unittest.main()
