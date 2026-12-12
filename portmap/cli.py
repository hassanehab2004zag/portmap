"""Command line interface: map, audit, find and report."""

from __future__ import annotations

import argparse
import sys
from typing import Dict, List, NoReturn, Optional, Sequence, Tuple

from . import __version__
from .audit import audit, build_port_map, count_by_severity
from .model import ArpEntry, Interface, MacEntry
from .parsers import normalize_mac, parse_arp, parse_interfaces, parse_mac_table
from .render import (
    render_csv,
    render_findings_table,
    render_json,
    render_markdown_report,
    render_port_table,
)

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _fail(message: str) -> NoReturn:
    """Print a one-line error to stderr and exit with status 1."""
    sys.stderr.write(message.rstrip() + "\n")
    raise SystemExit(1)


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError as error:
        _fail("portmap: cannot read {}: {}".format(path, error))


def load_tables(args: argparse.Namespace) -> Tuple[List[MacEntry], List[Interface], List[ArpEntry]]:
    mac_entries = parse_mac_table(_read(args.mac_table))
    interfaces = parse_interfaces(_read(args.interfaces))
    arp_entries = parse_arp(_read(args.arp))
    if not mac_entries:
        _fail(
            "portmap: no MAC entries found in {}. Expected the output of "
            "`show mac address-table`.".format(args.mac_table)
        )
    if not interfaces:
        _fail(
            "portmap: no interfaces found in {}. Expected the output of "
            "`show interfaces status`.".format(args.interfaces)
        )
    return mac_entries, interfaces, arp_entries


def load_allowlist(path: Optional[str]) -> Dict[str, str]:
    """Read a CSV of known devices: ``mac,label`` with an optional header row."""
    devices: Dict[str, str] = {}
    if not path:
        return devices
    for number, raw in enumerate(_read(path).splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split(",")]
        mac = normalize_mac(parts[0])
        if mac is None:
            if parts[0].lower() in {"mac", "mac_address", "mac address"}:
                continue
            _fail("portmap: {}:{}: not a MAC address: {}".format(path, number, parts[0]))
        devices[mac] = parts[1] if len(parts) > 1 and parts[1] else "known device"
    return devices


def _write(text: str, output: Optional[str]) -> None:
    if not output or output == "-":
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
        return
    with open(output, "w", encoding="utf-8") as handle:
        handle.write(text if text.endswith("\n") else text + "\n")


def _add_sources(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--mac-table", required=True, help="file with `show mac address-table` output")
    parser.add_argument("--interfaces", required=True, help="file with `show interfaces status` output")
    parser.add_argument("--arp", required=True, help="file with `show arp` or `show ip arp` output")
    parser.add_argument("--switch", default="switch", help="switch name used in reports (default: switch)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portmap",
        description="Turn captured switch output into a port map: which MAC and IP sits on "
        "which physical port, plus loop and hygiene findings.",
    )
    parser.add_argument("--version", action="version", version="portmap {}".format(__version__))
    subparsers = parser.add_subparsers(dest="command", required=True)

    map_parser = subparsers.add_parser("map", help="print the port map")
    _add_sources(map_parser)
    map_parser.add_argument(
        "--format", choices=["table", "json", "csv", "markdown"], default="table"
    )
    map_parser.add_argument("-o", "--output", help="write to this file instead of stdout")

    audit_parser = subparsers.add_parser("audit", help="print findings for the switch")
    _add_sources(audit_parser)
    audit_parser.add_argument("--allowlist", help="CSV of known devices: mac[,label]")
    audit_parser.add_argument("--format", choices=["table", "json", "markdown"], default="table")
    audit_parser.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        help="exit with status 1 when a finding at or above this severity exists",
    )
    audit_parser.add_argument("-o", "--output", help="write to this file instead of stdout")

    find_parser = subparsers.add_parser("find", help="find the port for a MAC or IP address")
    _add_sources(find_parser)
    target = find_parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--mac", help="MAC address in any common format")
    target.add_argument("--ip", help="IPv4 address seen in the ARP table")
    target.add_argument("--port", help="interface name, e.g. Gi1/0/12")
    find_parser.add_argument("--format", choices=["table", "json"], default="table")

    report_parser = subparsers.add_parser("report", help="write a Markdown report")
    _add_sources(report_parser)
    report_parser.add_argument("--allowlist", help="CSV of known devices: mac[,label]")
    report_parser.add_argument("-o", "--output", default="-", help="output file (default: stdout)")

    return parser


def _find_rows(args: argparse.Namespace, rows, arp_entries: Sequence[ArpEntry]):
    if args.mac:
        wanted = normalize_mac(args.mac)
        if wanted is None:
            _fail("portmap: not a MAC address: {}".format(args.mac))
        return [row for row in rows if row.mac == wanted]
    if args.ip:
        wanted = args.ip.strip()
        macs = {entry.mac for entry in arp_entries if entry.ip == wanted and entry.mac}
        if not macs:
            return []
        return [row for row in rows if row.mac in macs]
    wanted = args.port.strip().lower()
    return [row for row in rows if row.port.lower() == wanted]


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    mac_entries, interfaces, arp_entries = load_tables(args)
    allowlist = load_allowlist(getattr(args, "allowlist", None))
    rows = build_port_map(mac_entries, interfaces, arp_entries, allowlist)

    if args.command == "map":
        if args.format == "json":
            text = render_json(args.switch, rows)
        elif args.format == "csv":
            text = render_csv(rows)
        elif args.format == "markdown":
            text = render_markdown_report(args.switch, rows, [], count_by_severity([]))
        else:
            text = render_port_table(rows)
        _write(text, args.output)
        return 0

    findings = audit(rows, mac_entries, arp_entries, interfaces, allowlist)
    counts = count_by_severity(findings)

    if args.command == "audit":
        if args.format == "json":
            text = render_json(args.switch, rows, findings)
        elif args.format == "markdown":
            text = render_markdown_report(args.switch, rows, findings, counts)
        else:
            text = render_findings_table(findings)
        _write(text, args.output)
        if args.fail_on:
            threshold = SEVERITY_RANK[args.fail_on]
            if any(SEVERITY_RANK.get(finding.severity, 9) <= threshold for finding in findings):
                return 1
        return 0

    if args.command == "find":
        matches = _find_rows(args, rows, arp_entries)
        if not matches:
            sys.stderr.write("portmap: nothing matched on {}\n".format(args.switch))
            return 1
        if args.format == "json":
            text = render_json(args.switch, matches)
        else:
            text = render_port_table(matches)
        _write(text, None)
        return 0

    if args.command == "report":
        text = render_markdown_report(args.switch, rows, findings, counts)
        _write(text, args.output)
        return 0

    parser.error("unknown command: {}".format(args.command))
    return 2
