# portmap

Which switch port is this device on?

portmap turns three commands you already know how to run into one table: the
MAC and IP of every device, the physical port it is plugged into, the port
description and the vendor.

```
PORT      STATUS      VLAN   MAC             IP           VENDOR    MACs  DESCRIPTION
--------  ----------  -----  --------------  -----------  --------  ----  ---------------
Gi1/0/3   connected   10     3c97.0e12.3344  10.20.10.11  Intel     2     PC-Reception
Gi1/0/12  connected   10     001a.2b3c.4d5e  10.20.10.25  Cisco     1     PC-Lab-1
Gi1/0/13  connected   10     001a.2b3c.4d5e  10.20.10.25  Cisco     2     unknown
Gi1/0/14  connected   10     -               -            -         0     Camera-Entrance
Po1       connected   trunk  0018.fe00.aa11  10.20.10.1   HP        5     Uplink-Core-SW2
```

## The problem

A user calls: "the network is down, and I am at the reception desk". You know
their IP address from the ticket. The switch knows which port learned their
MAC address, but not their IP. The ARP table knows the IP and the MAC, but not
the port. Answering one question takes three commands and a join you do in
your head, while the user waits on the phone.

portmap does that join, and then checks the result for the things that cause
the next ticket: the same MAC on two ports (a loop), a port that is up with
nothing learned on it, idle ports nobody shut down, and devices that are not
on your list.

## Install

No dependencies. Python 3.10 or newer.

```bash
git clone https://github.com/hassanehab2004zag/portmap.git
cd portmap
python -m portmap --version
```

Optionally install the `portmap` command:

```bash
pip install -e .
```

## Use it

Capture three commands from the switch over SSH, telnet or a console cable.
Turn the pager off first so the output is not cut with `--More--`:

```
SW1#terminal length 0
SW1#show mac address-table
SW1#show interfaces status
SW1#show arp
```

Save each output to a text file: on IOS 15 and later you can write it straight
to flash with `show mac address-table | redirect flash:mac.txt`, otherwise log
your terminal session and copy the text. Then:

```bash
python -m portmap map \
  --mac-table samples/sw1_mac.txt \
  --interfaces samples/sw1_interfaces.txt \
  --arp samples/sw1_arp.txt \
  --switch SW1
```

The three files in `samples/` are a sanitized 16-port switch with a loop, an
idle block, a phone on the same port as a PC, and one unknown device.

### Find one device

Keep the three file arguments in a shell variable so the commands stay short:

```bash
SRC="--mac-table samples/sw1_mac.txt --interfaces samples/sw1_interfaces.txt --arp samples/sw1_arp.txt"

python -m portmap find --ip 10.20.10.25 $SRC      # by the IP in the ticket
python -m portmap find --mac 3C:97:0E:12:33:44 $SRC   # any MAC format
python -m portmap find --port gi1/0/6 $SRC        # what is on this port?
```

### Audit the switch

```bash
python -m portmap audit \
  --mac-table samples/sw1_mac.txt \
  --interfaces samples/sw1_interfaces.txt \
  --arp samples/sw1_arp.txt \
  --allowlist samples/sw1_devices.csv \
  --switch SW1
```

```
[HIGH] duplicate-mac
      001a.2b3c.4d5e is learned on 2 ports in VLAN 10 (Gi1/0/12, Gi1/0/13). Expect a loop, a
      duplicated virtual MAC or a spoofed address: check spanning-tree and port security.
[MEDIUM] connected-no-mac
      Gi1/0/14 (Camera-Entrance) shows connected but has no MAC address in the table: port
      security may be blocking it, the device may be silent, or the link may be flapping.
[MEDIUM] unknown-device
      18fd.74aa.bbcc is not in the allowlist: VLAN 10, port Gi1/0/13, IP 10.20.10.26, vendor
      Routerboard (MikroTik).
[LOW] idle-ports
      4 port(s) are not connected (Gi1/0/8, Gi1/0/9, Gi1/0/15, Gi1/0/16). These are the first
      candidates for shutdown, unused-VLAN parking or port security.
[LOW] stale-arp
      1 ARP entry points at MAC addresses this switch has not learned: 10.20.10.60
      (6c3b.6b99.8877). Usually an expired cache entry or a host that moved.
[INFO] shared-port
      Po1 (Uplink-Core-SW2) is an uplink/trunk port carrying 5 MAC addresses. Devices seen
      through it sit on another switch; look them up there before touching this port.
```

`--fail-on high` makes the command exit with status 1 when a high finding
exists, so the same check can run from a script or a cron job.

### Write a report

```bash
python -m portmap report ... -o docs/port-map-SW1.md
```

`docs/sample-report.md` is the output for the sample switch: a summary, the
full port table and the findings, ready to paste into a ticket or a handover
document.

### Output formats

`map` prints a table by default and also does `--format json`, `--format csv`
and `--format markdown`. `audit` does table, json and markdown. JSON is the one
to script against: one object per port, one object per finding.

## Findings

| Code | Severity | What it means |
| --- | --- | --- |
| `duplicate-mac` | high | The same MAC is learned on more than one port in the same VLAN: a loop, a cloned VM MAC or a spoofed address. |
| `connected-no-mac` | medium | The port is up but the switch learned nothing on it: port security, a silent device, or a flapping link. |
| `unknown-device` | medium | A device that is not in the allowlist you supplied, with its VLAN, port, IP and vendor. |
| `idle-ports` | low | Ports that are not connected or administratively down, grouped into one finding. |
| `stale-arp` | low | ARP entries whose MAC the switch has not learned: an expired cache entry, or a host that moved. |
| `shared-port` | info | A trunk or uplink carrying many MACs. Normal, but those devices are on another switch. |

The allowlist is a plain CSV, one device per line:

```csv
mac,label
3c97.0e12.3344,PC-Reception
0050.56aa.bb01,File server
```

## Input it understands

- `show mac address-table` on Cisco IOS / IOS-XE, and the NX-OS layout with
  the age and flag columns and the `*` / `G` marker columns.
- `show interfaces status` on IOS / IOS-XE (name, status, VLAN, duplex, speed,
  media). Trunk ports and ports whose description contains `uplink` are
  treated as uplinks.
- `show arp` / `show ip arp` on IOS and NX-OS, including `Incomplete` entries.
- MAC addresses in dotted, colon, hyphen or plain form, in any case.
- Pager artefacts (`--More--` and the backspaces that come with it) are
  ignored.

## How it works

1. **Parse.** Each command becomes a list of small records. The parsers work on
   text, so nothing here needs a driver or a library.
2. **Join.** Ports come from the interface table, MACs are attached to their
   port, and ARP fills in the IP. On a port with a phone and a PC, the MAC in
   the lowest VLAN is shown and the `MACs` column tells you there is more than
   one.
3. **Audit.** The joined map is checked for the six findings above, sorted by
   severity.

portmap never connects to a device and stores nothing. It reads files you
already captured.

## Limitations

- Input is text, not a live session: no SSH, SNMP or NETCONF. That is on
  purpose, so the tool works on any switch you can reach by any means.
- The vendor table in `portmap/oui.py` is a short hand-written list of common
  vendors, not the IEEE registry. An unknown prefix prints `-`, not a guess.
- If you do not pass the interface table, ports still appear (from the MAC
  table) with status `unknown`, but without descriptions or VLANs.
- The parsers were written and tested against sanitized IOS and NX-OS output
  in `samples/` and `tests/`. A switch that prints a different column layout
  may need a small parser change.

## Tests

```bash
python -m unittest discover -s tests -v
```

51 tests cover the parsers (including pagination, NX-OS rows, incomplete ARP
entries and MAC formats), the join, every finding, the renderers and the CLI
end to end.

## Layout

```
portmap/
  parsers.py   text in, records out
  audit.py     join the tables, then find problems
  render.py    table, CSV, JSON and Markdown
  cli.py       map, audit, find, report
  oui.py       small vendor table
samples/       sanitized switch output used by the tests and the docs
tests/         unittest suite
```

## License

MIT. See [LICENSE](LICENSE).

Built by [Hassan Ehab](https://github.com/hassanehab2004zag) as a working tool
for day-to-day IT support, and as a practice project on real switch output.
