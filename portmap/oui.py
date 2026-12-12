"""A tiny vendor lookup for the most common network and client OUIs.

This is deliberately a short hand-written table, not the IEEE registry: it
answers "is this a phone, an access point or a PC?" for the vendors that show
up on a typical Egyptian office LAN. Unknown prefixes return "" instead of a
guess.
"""

from __future__ import annotations

# key: first six hex digits of the MAC, lower case, no separators
_OUI = {
    "00000c": "Cisco",
    "001a2b": "Cisco",
    "001b0c": "Cisco",
    "0026cb": "Cisco",
    "f4cfe2": "Cisco",
    "001122": "Cisco",
    "0018fe": "HP",
    "3c5282": "HP",
    "941882": "HP (Aruba)",
    "b4b686": "HP (Aruba)",
    "000b86": "Aruba",
    "001b21": "Intel",
    "3c970e": "Intel",
    "8c1645": "Intel",
    "e4a471": "Intel",
    "001c42": "Parallels",
    "005056": "VMware",
    "000c29": "VMware",
    "080027": "VirtualBox",
    "525400": "QEMU/KVM",
    "b827eb": "Raspberry Pi",
    "dca632": "Raspberry Pi",
    "00155d": "Microsoft Hyper-V",
    "001dd8": "Microsoft",
    "001e58": "D-Link",
    "1cbdb9": "D-Link",
    "0023cd": "TP-Link",
    "50c7bf": "TP-Link",
    "a42bb0": "TP-Link",
    "0018e7": "Cameo/Realtek",
    "00e04c": "Realtek",
    "001cc0": "Realtek",
    "e0d55e": "Giga-Byte",
    "001a8c": "Fortinet",
    "00090f": "Fortinet",
    "085b0e": "Fortinet",
    "0418d6": "Ubiquiti",
    "245a4c": "Ubiquiti",
    "788a20": "Ubiquiti",
    "2cc81b": "Ubiquiti",
    "18fd74": "Routerboard (MikroTik)",
    "4c5e0c": "MikroTik",
    "6c3b6b": "MikroTik",
    "744d28": "MikroTik",
    "d4ca6d": "MikroTik",
    "0018de": "Intel",
    "002500": "Apple",
    "3c0754": "Apple",
    "a4c361": "Apple",
    "f01898": "Apple",
    "f0766f": "Apple",
    "0021cc": "Samsung",
    "34aa8b": "Samsung",
    "5001bb": "Samsung",
    "8425db": "Samsung",
    "001a11": "Google",
    "3c5ab4": "Google",
    "f4f5d8": "Google",
    "0018ae": "Huawei",
    "00259e": "Huawei",
    "48db50": "Huawei",
    "e0247f": "Huawei",
    "0c8268": "Tenda",
    "c83a35": "Tenda",
    "001c10": "Cisco-Linksys",
    "0017c9": "Samsung",
    "0016ea": "Intel",
    "0090a9": "Western Digital",
    "0014ee": "Western Digital",
    "3c7c3f": "Brother",
    "00248c": "ASUSTek",
    "1c872c": "ASUSTek",
    "f832e4": "ASUSTek",
    "0016e6": "Giga-Byte",
    "0050f2": "Microsoft",
    "0019d2": "Intel",
}


def vendor_for(mac: str) -> str:
    """Return a vendor name for a normalized MAC, or "" when it is unknown."""
    if not mac:
        return ""
    key = mac.replace(".", "").replace(":", "").lower()[:6]
    return _OUI.get(key, "")
