import unittest

from portmap.audit import audit, build_port_map, count_by_severity, ip_by_mac, macs_by_port
from portmap.model import ArpEntry, Interface, MacEntry


def mac(vlan, address, port, entry_type="DYNAMIC"):
    return MacEntry(vlan=vlan, mac=address, entry_type=entry_type, port=port)


class PortMapTests(unittest.TestCase):
    def setUp(self):
        self.mac_entries = [
            mac(10, "001a.2b3c.4d5e", "Gi1/0/1"),
            mac(20, "0023.cd00.1122", "Gi1/0/1"),
            mac(None, "0100.0ccc.cccc", "CPU"),
            mac(10, "0018.fe00.aa11", "Po1"),
            mac(10, "0018.fe00.aa22", "Po1"),
            mac(10, "0018.fe00.aa33", "Gi1/0/9"),
        ]
        self.interfaces = [
            Interface(port="Gi1/0/1", name="PC-Reception", status="connected", vlan="10"),
            Interface(port="Gi1/0/2", name="spare", status="notconnect", vlan="10"),
            Interface(port="Po1", name="Uplink-Core", status="connected", vlan="trunk"),
        ]
        self.arp = [
            ArpEntry(ip="10.20.10.11", mac="001a.2b3c.4d5e", interface="Vlan10"),
            ArpEntry(ip="10.20.10.99", mac=None, interface=""),
        ]

    def test_data_vlan_mac_is_shown_on_a_shared_port(self):
        rows = {row.port: row for row in build_port_map(self.mac_entries, self.interfaces, self.arp)}
        self.assertEqual(rows["Gi1/0/1"].mac, "001a.2b3c.4d5e")
        self.assertEqual(rows["Gi1/0/1"].mac_count, 2)
        self.assertEqual(rows["Gi1/0/1"].ip, "10.20.10.11")
        self.assertEqual(rows["Gi1/0/1"].vendor, "Cisco")

    def test_ports_missing_from_the_interface_table_are_kept(self):
        rows = {row.port: row for row in build_port_map(self.mac_entries, self.interfaces, self.arp)}
        self.assertEqual(rows["Gi1/0/9"].status, "unknown")
        self.assertEqual(rows["Gi1/0/9"].mac, "0018.fe00.aa33")

    def test_switch_pseudo_ports_are_dropped(self):
        rows = build_port_map(self.mac_entries, self.interfaces, self.arp)
        self.assertNotIn("CPU", [row.port for row in rows])

    def test_ports_sort_naturally(self):
        mac_entries = [mac(10, "0018.fe00.aa11", "Gi1/0/10"), mac(10, "0018.fe00.aa22", "Gi1/0/2")]
        rows = build_port_map(mac_entries, [], [])
        self.assertEqual([row.port for row in rows], ["Gi1/0/2", "Gi1/0/10"])

    def test_shared_flag_marks_uplink_with_several_macs(self):
        rows = {row.port: row for row in build_port_map(self.mac_entries, self.interfaces, self.arp)}
        self.assertTrue(rows["Po1"].shared)

    def test_helpers(self):
        grouped = macs_by_port(self.mac_entries)
        self.assertEqual(len(grouped["Po1"]), 2)
        self.assertEqual(ip_by_mac(self.arp)["001a.2b3c.4d5e"], "10.20.10.11")


class AuditTests(unittest.TestCase):
    def build(self, allowlist=None):
        mac_entries = [
            mac(10, "001a.2b3c.4d5e", "Gi1/0/12"),
            mac(10, "001a.2b3c.4d5e", "Gi1/0/13"),
            mac(10, "18fd.74aa.bbcc", "Gi1/0/13"),
            mac(10, "0018.fe00.aa11", "Po1"),
            mac(10, "0018.fe00.aa22", "Po1"),
            mac(10, "0018.fe00.aa33", "Po1"),
        ]
        interfaces = [
            Interface(port="Gi1/0/12", name="PC-Lab-1", status="connected", vlan="10"),
            Interface(port="Gi1/0/13", name="unknown", status="connected", vlan="10"),
            Interface(port="Gi1/0/14", name="Camera", status="connected", vlan="10"),
            Interface(port="Gi1/0/15", name="spare", status="notconnect", vlan="10"),
            Interface(port="Gi1/0/16", name="spare", status="disabled", vlan="10"),
            Interface(port="Po1", name="Uplink-Core", status="connected", vlan="trunk"),
        ]
        arp = [
            ArpEntry(ip="10.20.10.25", mac="001a.2b3c.4d5e", interface="Vlan10"),
            ArpEntry(ip="10.20.10.60", mac="6c3b.6b99.8877", interface="Vlan10"),
        ]
        rows = build_port_map(mac_entries, interfaces, arp, allowlist)
        return audit(rows, mac_entries, arp, interfaces, allowlist)

    def test_duplicate_mac_is_high_and_lists_both_ports(self):
        findings = [finding for finding in self.build() if finding.code == "duplicate-mac"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("Gi1/0/12", findings[0].message)
        self.assertIn("Gi1/0/13", findings[0].message)

    def test_connected_port_without_mac(self):
        findings = [finding for finding in self.build() if finding.code == "connected-no-mac"]
        self.assertEqual([finding.port for finding in findings], ["Gi1/0/14"])

    def test_idle_ports_are_one_finding(self):
        findings = [finding for finding in self.build() if finding.code == "idle-ports"]
        self.assertEqual(len(findings), 1)
        self.assertIn("Gi1/0/15", findings[0].message)
        self.assertIn("Gi1/0/16", findings[0].message)

    def test_shared_port_for_uplink(self):
        findings = [finding for finding in self.build() if finding.code == "shared-port"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].port, "Po1")
        self.assertEqual(findings[0].severity, "info")

    def test_stale_arp(self):
        findings = [finding for finding in self.build() if finding.code == "stale-arp"]
        self.assertEqual(len(findings), 1)
        self.assertIn("10.20.10.60", findings[0].message)

    def test_unknown_devices_only_with_an_allowlist(self):
        self.assertFalse([finding for finding in self.build() if finding.code == "unknown-device"])
        allowlist = {"001a.2b3c.4d5e": "PC-Lab-1"}
        findings = [finding for finding in self.build(allowlist) if finding.code == "unknown-device"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].mac, "18fd.74aa.bbcc")
        self.assertEqual(findings[0].port, "Gi1/0/13")
        self.assertIn("MikroTik", findings[0].message)

    def test_findings_are_sorted_by_severity(self):
        findings = self.build()
        severities = [finding.severity for finding in findings]
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        self.assertEqual(severities, sorted(severities, key=lambda value: order[value]))

    def test_counts(self):
        counts = count_by_severity(self.build())
        self.assertEqual(counts["high"], 1)
        self.assertGreaterEqual(counts["medium"], 1)


if __name__ == "__main__":
    unittest.main()
