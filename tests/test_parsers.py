import unittest

from portmap.parsers import normalize_mac, parse_arp, parse_interfaces, parse_mac_table

IOS_MAC = """SW1#show mac address-table
          Mac Address Table
-------------------------------------------

Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 All    0100.0ccc.cccc    STATIC      CPU
  10    001a.2b3c.4d5e    DYNAMIC     Gi1/0/12
  20    0023.cd00.1122    DYNAMIC     Gi1/0/3
  30    0050.56aa.bb01    DYNAMIC     Gi1/0/10
Total Mac Addresses for this criterion: 4
"""

IOS_MAC_PAGED = """Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  10    001a.2b3c.4d5e    DYNAMIC     Gi1/0/12
--More-- \x08\x08\x08\x08\x08\x08\x08\x08\x08
  10    0018.fe00.aa11    DYNAMIC     Gi1/0/1
"""

NXOS_MAC = """switch# show mac address-table
Legend:
        * - primary entry, G - Gateway, C - Control Plane
   VLAN     MAC Address      Type      age     Secure NTFY Ports
---------+-----------------+--------+---------+------+----+------------------
*  10     001a.2b3c.4d5e   dynamic   0         F    F    Eth1/12
G  -      0018.fe00.aa99   static    -         F    F    sup-eth1
"""

IOS_INTERFACES = """Port      Name               Status       Vlan       Duplex  Speed Type
Gi1/0/1   Uplink-Core-SW2    connected    trunk      a-full  a-1000 10/100/1000BaseTX
Gi1/0/12  PC-Reception       connected    10         a-full  a-1000 10/100/1000BaseTX
Gi1/0/20                     notconnect   10         auto    auto   10/100/1000BaseTX
Gi1/0/21  Spare-Port         disabled     10         auto    auto   10/100/1000BaseTX
"""

IOS_ARP = """Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  10.20.10.25             12   001a.2b3c.4d5e  ARPA   Vlan10
Internet  10.20.10.99              3   Incomplete      ARPA
"""

NXOS_ARP = """Address         Hardware Addr    Interface
10.20.10.25     001a.2b3c.4d5e   Vlan10
"""


class NormalizeMacTests(unittest.TestCase):
    def test_dotted(self):
        self.assertEqual(normalize_mac("001a.2b3c.4d5e"), "001a.2b3c.4d5e")

    def test_colon(self):
        self.assertEqual(normalize_mac("00:1A:2B:3C:4D:5E"), "001a.2b3c.4d5e")

    def test_hyphen_and_plain(self):
        self.assertEqual(normalize_mac("00-1a-2b-3c-4d-5e"), "001a.2b3c.4d5e")
        self.assertEqual(normalize_mac("001a2b3c4d5e"), "001a.2b3c.4d5e")

    def test_rejects_non_mac(self):
        for value in ["", "001a.2b3c", "Incomplete", "----", "Gi1/0/12", "001a.2b3c.4d5g"]:
            with self.subTest(value=value):
                self.assertIsNone(normalize_mac(value))


class MacTableTests(unittest.TestCase):
    def test_ios_table(self):
        entries = parse_mac_table(IOS_MAC)
        self.assertEqual(len(entries), 4)
        first = entries[1]
        self.assertEqual(first.vlan, 10)
        self.assertEqual(first.mac, "001a.2b3c.4d5e")
        self.assertEqual(first.entry_type, "DYNAMIC")
        self.assertEqual(first.port, "Gi1/0/12")

    def test_static_cpu_entry_kept_but_vlan_none(self):
        entries = parse_mac_table(IOS_MAC)
        self.assertIsNone(entries[0].vlan)
        self.assertEqual(entries[0].port, "CPU")

    def test_pagination_is_ignored(self):
        entries = parse_mac_table(IOS_MAC_PAGED)
        self.assertEqual([entry.port for entry in entries], ["Gi1/0/12", "Gi1/0/1"])

    def test_nxos_table_with_age_and_flag_columns(self):
        entries = parse_mac_table(NXOS_MAC)
        self.assertEqual(entries[0].port, "Eth1/12")
        self.assertEqual(entries[0].vlan, 10)
        self.assertEqual(entries[1].port, "sup-eth1")

    def test_empty_text(self):
        self.assertEqual(parse_mac_table(""), [])


class InterfaceTests(unittest.TestCase):
    def test_rows(self):
        interfaces = parse_interfaces(IOS_INTERFACES)
        self.assertEqual(len(interfaces), 4)
        self.assertEqual(interfaces[0].name, "Uplink-Core-SW2")
        self.assertEqual(interfaces[0].vlan, "trunk")
        self.assertTrue(interfaces[0].is_uplink)
        self.assertEqual(interfaces[1].speed, "a-1000")

    def test_missing_name(self):
        interfaces = parse_interfaces(IOS_INTERFACES)
        spare = interfaces[2]
        self.assertEqual(spare.name, "")
        self.assertEqual(spare.status, "notconnect")
        self.assertFalse(spare.is_connected)

    def test_header_is_not_a_port(self):
        interfaces = parse_interfaces(IOS_INTERFACES)
        self.assertNotIn("Port", [interface.port for interface in interfaces])


class ArpTests(unittest.TestCase):
    def test_ios(self):
        entries = parse_arp(IOS_ARP)
        self.assertEqual(entries[0].ip, "10.20.10.25")
        self.assertEqual(entries[0].mac, "001a.2b3c.4d5e")
        self.assertEqual(entries[0].interface, "Vlan10")

    def test_incomplete_entry_keeps_ip_without_mac(self):
        entries = parse_arp(IOS_ARP)
        self.assertEqual(entries[1].ip, "10.20.10.99")
        self.assertIsNone(entries[1].mac)
        self.assertEqual(entries[1].interface, "")

    def test_nxos_short_form(self):
        entries = parse_arp(NXOS_ARP)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].ip, "10.20.10.25")
        self.assertEqual(entries[0].interface, "Vlan10")


if __name__ == "__main__":
    unittest.main()
