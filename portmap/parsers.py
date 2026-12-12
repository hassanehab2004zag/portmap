"""Parsers for Cisco-style CLI output.

Every parser takes the raw text of one command exactly as it came back from
the device (pagination artefacts such as ``--More--`` are tolerated) and
returns plain dataclasses. Nothing here talks to a switch: you capture the
text yourself with SSH, telnet, a console cable or ``show ... | tee``, then
hand the file to portmap.
"""

from __future__ import annotations

import re
from typing import List, Optional

from .model import ArpEntry, Interface, MacEntry

_NON_HEX = re.compile(r"[^0-9a-fA-F]")
_HEX12 = re.compile(r"^[0-9a-f]{12}$")
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_PORT_NAME = re.compile(r"^[A-Za-z]{1,6}[- ]?\d")

# Words a switch prints in the Status column of `show interfaces status`.
STATUS_WORDS = {
    "connected",
    "notconnect",
    "disabled",
    "err-disabled",
    "errdisabled",
    "sfpabsent",
    "monitor",
    "suspended",
    "inactive",
    "standby",
    "up",
    "down",
    "admin-down",
}

_MAC_TABLE_NOISE = (
    "total mac address",
    "legend",
    "unicast entries",
    "multicast entries",
    "all entries",
    "secure mac address",
)


def normalize_mac(raw: str) -> Optional[str]:
    """Return a MAC as ``001a.2b3c.4d5e``, or None if the text is not a MAC.

    Accepts the dotted Cisco form, colon separated, hyphen separated and the
    plain 12 character form, in either case.
    """
    if not raw:
        return None
    digits = _NON_HEX.sub("", raw).lower()
    if len(digits) != 12 or not _HEX12.match(digits):
        return None
    return "{}.{}.{}".format(digits[0:4], digits[4:8], digits[8:12])


def _clean_lines(text: str) -> List[str]:
    """Split text into non-empty lines with pager noise removed."""
    lines = []
    for raw in text.splitlines():
        line = raw.replace("\x08", "").replace("--More--", "").replace("--More-- ", "")
        line = line.replace("--More--", "").rstrip()
        if line.strip():
            lines.append(line)
    return lines


def parse_mac_table(text: str) -> List[MacEntry]:
    """Parse ``show mac address-table`` from IOS and NX-OS style switches.

    NX-OS rows carry extra age and flag columns, and a leading marker column
    (``*`` for a local entry, ``G`` for a gateway entry), so the parser drops
    those before reading the port name.
    """
    entries: List[MacEntry] = []
    for line in _clean_lines(text):
        stripped = line.strip()
        lowered = stripped.lower()
        if any(lowered.startswith(noise) for noise in _MAC_TABLE_NOISE):
            continue
        tokens = stripped.split()
        if not tokens:
            continue
        # NX-OS marker columns: "*", "G -", "C -", "+"
        while tokens and tokens[0] == "*":
            tokens = tokens[1:]
        if len(tokens) >= 2 and tokens[0].upper() in {"G", "C"}:
            tokens = tokens[1:]
        if len(tokens) < 4:
            continue
        vlan_token = tokens[0]
        mac = normalize_mac(tokens[1])
        if mac is None:
            continue
        if vlan_token.isdigit():
            vlan: Optional[int] = int(vlan_token)
        elif vlan_token.lower() in {"all", "-"}:
            vlan = None
        else:
            continue
        entry_type = tokens[2].upper()
        rest = tokens[3:]
        # NX-OS age and flag columns sit between the type and the port.
        while len(rest) > 1 and (rest[0].isdigit() or rest[0] in {"F", "C", "T", "-"}):
            rest = rest[1:]
        port = " ".join(rest)
        if not port:
            continue
        entries.append(MacEntry(vlan=vlan, mac=mac, entry_type=entry_type, port=port))
    return entries


def parse_interfaces(text: str) -> List[Interface]:
    """Parse ``show interfaces status`` (Cisco IOS / IOS-XE)."""
    interfaces: List[Interface] = []
    for line in _clean_lines(text):
        tokens = line.split()
        if len(tokens) < 3:
            continue
        port = tokens[0]
        if not _PORT_NAME.match(port):
            continue
        status_index = None
        for index in range(1, len(tokens)):
            if tokens[index].lower() in STATUS_WORDS:
                status_index = index
                break
        if status_index is None or status_index + 1 >= len(tokens):
            continue
        name = " ".join(tokens[1:status_index])
        status = tokens[status_index].lower()
        vlan = tokens[status_index + 1]
        tail = tokens[status_index + 2 :]
        interfaces.append(
            Interface(
                port=port,
                name=name,
                status=status,
                vlan=vlan,
                duplex=tail[0] if len(tail) > 0 else "",
                speed=tail[1] if len(tail) > 1 else "",
                media=" ".join(tail[2:]) if len(tail) > 2 else "",
            )
        )
    return interfaces


def parse_arp(text: str) -> List[ArpEntry]:
    """Parse ``show arp`` / ``show ip arp`` on IOS and NX-OS.

    Handles both the IOS layout (Protocol Address Age Hardware-Addr Type
    Interface) and the shorter NX-OS layout (Address Hardware-Addr Interface).
    Incomplete entries keep their IP with ``mac=None``.
    """
    entries: List[ArpEntry] = []
    for line in _clean_lines(text):
        tokens = line.split()
        if not tokens:
            continue
        first = tokens[0].lower()
        if first in {"protocol", "flags", "address", "total"}:
            continue
        if first in {"internet", "ip"}:
            if len(tokens) < 4 or not _IPV4.match(tokens[1]):
                continue
            ip = tokens[1]
            age = tokens[2]
            mac = normalize_mac(tokens[3])
            interface = ""
            type_index = None
            for index in range(3, len(tokens)):
                if tokens[index].upper() == "ARPA":
                    type_index = index
                    break
            if type_index is not None and type_index + 1 < len(tokens):
                interface = tokens[type_index + 1]
            entries.append(ArpEntry(ip=ip, mac=mac, interface=interface, age=age))
            continue
        # NX-OS: "10.20.10.25  001a.2b3c.4d5e  Vlan10"
        if _IPV4.match(tokens[0]) and len(tokens) >= 2:
            mac = normalize_mac(tokens[1])
            if mac is None:
                continue
            interface = tokens[2] if len(tokens) > 2 else ""
            entries.append(ArpEntry(ip=tokens[0], mac=mac, interface=interface, age=""))
    return entries
