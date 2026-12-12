"""Join the three tables into a port map and turn it into findings."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Sequence

from .model import ArpEntry, Finding, Interface, MacEntry, PortRow
from .oui import vendor_for

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# Port states that mean "nothing is plugged in, or it is administratively off".
IDLE_STATUSES = {"notconnect", "disabled", "err-disabled", "errdisabled", "sfpabsent"}

# Pseudo ports the switch itself owns, never a physical port with a device.
LOCAL_PORTS = {"cpu", "sup", "sup-eth1", "router"}


def _port_sort_key(port: str):
    """Sort Gi1/0/2 before Gi1/0/10."""
    return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", port)]


def macs_by_port(mac_entries: Iterable[MacEntry]) -> Dict[str, List[MacEntry]]:
    grouped: Dict[str, List[MacEntry]] = defaultdict(list)
    for entry in mac_entries:
        grouped[entry.port].append(entry)
    return grouped


def ip_by_mac(arp_entries: Iterable[ArpEntry]) -> Dict[str, str]:
    mapping: Dict[str, str] = {}
    for entry in arp_entries:
        if entry.mac and entry.mac not in mapping:
            mapping[entry.mac] = entry.ip
    return mapping


def build_port_map(
    mac_entries: Sequence[MacEntry],
    interfaces: Sequence[Interface],
    arp_entries: Sequence[ArpEntry],
    allowlist: Optional[Dict[str, str]] = None,
) -> List[PortRow]:
    """One row per switch port, with the MAC and IP seen on it."""
    allowlist = allowlist or {}
    grouped = macs_by_port(mac_entries)
    ips = ip_by_mac(arp_entries)
    rows: List[PortRow] = []
    covered = set()

    for iface in interfaces:
        entries = sorted(grouped.get(iface.port, []), key=lambda entry: entry.vlan or 0)
        mac = entries[0].mac if entries else None
        rows.append(
            PortRow(
                port=iface.port,
                status=iface.status,
                vlan=iface.vlan,
                name=iface.name,
                mac=mac,
                ip=ips.get(mac) if mac else None,
                vendor=vendor_for(mac) if mac else "",
                device=allowlist.get(mac, "") if mac else "",
                mac_count=len(entries),
                shared=iface.is_uplink and len(entries) > 1,
            )
        )
        covered.add(iface.port)

    # Ports that learned a MAC but are missing from `show interfaces status`
    # (a port-channel, a stack member that was not captured, ...).
    for port in sorted(grouped, key=_port_sort_key):
        if port in covered or port.lower() in LOCAL_PORTS:
            continue
        entries = grouped[port]
        mac = entries[0].mac
        rows.append(
            PortRow(
                port=port,
                status="unknown",
                vlan=str(entries[0].vlan or ""),
                name="",
                mac=mac,
                ip=ips.get(mac),
                vendor=vendor_for(mac),
                device=allowlist.get(mac, ""),
                mac_count=len(entries),
                shared=len(entries) > 1,
            )
        )

    rows.sort(key=lambda row: _port_sort_key(row.port))
    return rows


def audit(
    port_map: Sequence[PortRow],
    mac_entries: Sequence[MacEntry],
    arp_entries: Sequence[ArpEntry],
    interfaces: Sequence[Interface],
    allowlist: Optional[Dict[str, str]] = None,
) -> List[Finding]:
    """Return the findings for one switch, most serious first."""
    allowlist = allowlist or {}
    findings: List[Finding] = []
    iface_by_port = {iface.port: iface for iface in interfaces}
    ips = ip_by_mac(arp_entries)

    # 1. The same MAC learned on more than one port: a loop, a duplicated
    #    VM MAC, or a spoofed address.
    ports_by_mac: Dict[tuple, set] = defaultdict(set)
    for entry in mac_entries:
        ports_by_mac[(entry.vlan, entry.mac)].add(entry.port)
    for (vlan, mac), ports in sorted(ports_by_mac.items(), key=lambda item: sorted(item[1])):
        if len(ports) > 1:
            ordered = sorted(ports, key=_port_sort_key)
            findings.append(
                Finding(
                    code="duplicate-mac",
                    severity="high",
                    message=(
                        "{} is learned on {} ports in VLAN {} ({}). Expect a loop, a "
                        "duplicated virtual MAC or a spoofed address: check spanning-tree "
                        "and port security on those ports.".format(
                            mac, len(ordered), vlan if vlan is not None else "n/a", ", ".join(ordered)
                        )
                    ),
                    port=", ".join(ordered),
                    mac=mac,
                    ip=ips.get(mac, ""),
                )
            )

    # 2. Uplinks and trunks: many MACs behind one port is normal, but it means
    #    the device is not physically on this switch.
    for row in port_map:
        iface = iface_by_port.get(row.port)
        if iface is None or not iface.is_uplink or row.mac_count == 0:
            continue
        findings.append(
            Finding(
                code="shared-port",
                severity="info",
                message=(
                    "{} ({}) is an uplink/trunk port carrying {} MAC addresses. Devices seen "
                    "through it sit on another switch; look them up there before touching "
                    "this port.".format(row.port, row.name or "no description", row.mac_count)
                ),
                port=row.port,
            )
        )

    # 3. Port is up but the switch has learned nothing on it.
    for row in port_map:
        iface = iface_by_port.get(row.port)
        if iface is None or iface.is_uplink:
            continue
        if row.status == "connected" and row.mac_count == 0:
            findings.append(
                Finding(
                    code="connected-no-mac",
                    severity="medium",
                    message=(
                        "{} ({}) shows connected but has no MAC address in the table: port "
                        "security may be blocking it, the device may be silent, or the link "
                        "may be flapping.".format(row.port, row.name or "no description")
                    ),
                    port=row.port,
                )
            )

    # 4. Idle ports, grouped into one finding so the list stays readable.
    idle = [
        row.port
        for row in port_map
        if row.status in IDLE_STATUSES
    ]
    if idle:
        shown = ", ".join(sorted(idle, key=_port_sort_key)[:12])
        more = "" if len(idle) <= 12 else " and {} more".format(len(idle) - 12)
        findings.append(
            Finding(
                code="idle-ports",
                severity="low",
                message=(
                    "{} port(s) are not connected ({}{}). These are the first candidates for "
                    "shutdown, unused-VLAN parking or port security.".format(len(idle), shown, more)
                ),
                port=", ".join(sorted(idle, key=_port_sort_key)[:12]),
            )
        )

    # 5. Devices that are not in the allowlist the engineer supplied.
    if allowlist:
        seen = set()
        for entry in mac_entries:
            if entry.mac in seen or entry.mac in allowlist:
                continue
            if entry.port.lower() in LOCAL_PORTS:
                continue
            seen.add(entry.mac)
            iface = iface_by_port.get(entry.port)
            if iface is not None and iface.is_uplink:
                continue
            findings.append(
                Finding(
                    code="unknown-device",
                    severity="medium",
                    message=(
                        "{} is not in the allowlist: VLAN {}, port {}{}{}.".format(
                            entry.mac,
                            entry.vlan if entry.vlan is not None else "n/a",
                            entry.port,
                            ", IP {}".format(ips[entry.mac]) if entry.mac in ips else "",
                            ", vendor {}".format(vendor_for(entry.mac)) if vendor_for(entry.mac) else "",
                        )
                    ),
                    port=entry.port,
                    mac=entry.mac,
                    ip=ips.get(entry.mac, ""),
                )
            )

    # 6. ARP entries whose MAC is no longer in the MAC table: stale cache, or a
    #    device that moved to another switch.
    mac_set = {entry.mac for entry in mac_entries}
    stale = [entry for entry in arp_entries if entry.mac and entry.mac not in mac_set]
    if stale:
        sample = ", ".join("{} ({})".format(entry.ip, entry.mac) for entry in stale[:5])
        findings.append(
            Finding(
                code="stale-arp",
                severity="low",
                message=(
                    "{} ARP {} at MAC addresses this switch has not learned: {}{}. "
                    "Usually an expired cache entry or a host that moved.".format(
                        len(stale),
                        "entry points" if len(stale) == 1 else "entries point",
                        sample,
                        " ..." if len(stale) > 5 else "",
                    )
                ),
            )
        )

    findings.sort(key=lambda finding: (SEVERITY_ORDER.get(finding.severity, 9), finding.code))
    return findings


def count_by_severity(findings: Iterable[Finding]) -> Dict[str, int]:
    counts = {severity: 0 for severity in ("high", "medium", "low", "info")}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts
