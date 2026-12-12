"""Small data classes shared by the parsers, the audit and the renderers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class MacEntry:
    """One row of `show mac address-table`."""

    vlan: Optional[int]
    mac: str  # normalized, e.g. "001a.2b3c.4d5e"
    entry_type: str  # DYNAMIC, STATIC, ...
    port: str


@dataclass(frozen=True)
class Interface:
    """One row of `show interfaces status`."""

    port: str
    name: str
    status: str
    vlan: str
    duplex: str = ""
    speed: str = ""
    media: str = ""

    @property
    def is_connected(self) -> bool:
        return self.status == "connected"

    @property
    def is_uplink(self) -> bool:
        """True for trunk ports and ports whose description marks them as uplinks."""
        name = self.name.lower()
        return self.vlan.lower() == "trunk" or "uplink" in name or name.startswith("up-")


@dataclass(frozen=True)
class ArpEntry:
    """One row of `show arp` / `show ip arp`."""

    ip: str
    mac: Optional[str]  # None when the switch printed "Incomplete"
    interface: str = ""
    age: str = ""


@dataclass
class PortRow:
    """One switch port with everything portmap knows about it."""

    port: str
    status: str
    vlan: str
    name: str = ""
    mac: Optional[str] = None
    ip: Optional[str] = None
    vendor: str = ""
    device: str = ""
    mac_count: int = 0
    shared: bool = False


@dataclass(frozen=True)
class Finding:
    """One thing worth looking at, with a severity an engineer can act on."""

    code: str
    severity: str  # high, medium, low, info
    message: str
    port: str = ""
    mac: str = ""
    ip: str = ""
