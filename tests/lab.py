"""A small simulated network for the tests.

core-sw1   Q-BRIDGE-MIB (FDB ids differ from VLAN ids, as on Junos), LLDP, ARP table.
access-sw2 BRIDGE-MIB only, Huawei-style interface names.

    printer 00:11:22:33:44:55 (192.0.2.50) --- access-sw2 GigabitEthernet0/0/1
    access-sw2 GigabitEthernet0/0/24 ======= core-sw1 ge-0/0/0   (uplink, LLDP both ways)
    server  00:aa:bb:cc:dd:01 (192.0.2.60) --- core-sw1 ge-0/0/1

The same data is written as snmpsim .snmprec files (for end-to-end tests over
real SNMP) and can be turned into a snapshot dict directly.
"""

from __future__ import annotations

import os

PRINTER = "00:11:22:33:44:55"
SERVER = "00:aa:bb:cc:dd:01"
CORE_SELF = "00:aa:bb:cc:dd:ff"
PHONES = [f"00:0c:29:00:00:{i:02x}" for i in range(1, 13)]  # 12 more stations behind access-sw2


def _mac_idx(mac: str) -> str:
    return ".".join(str(int(b, 16)) for b in mac.split(":"))


def _s(text: str) -> tuple[str, str]:
    return "4", text


def _i(n: int) -> tuple[str, str]:
    return "2", str(n)


def _x(mac: str) -> tuple[str, str]:
    return "4x", mac.replace(":", "")


def core_sw1() -> dict[str, tuple[str, str]]:
    r: dict = {"1.3.6.1.2.1.1.5.0": _s("core-sw1")}
    ifaces = {501: "ge-0/0/0", 502: "ge-0/0/1", 600: "irb.20"}
    for idx, name in ifaces.items():
        r[f"1.3.6.1.2.1.2.2.1.2.{idx}"] = _s(name)
        r[f"1.3.6.1.2.1.31.1.1.1.1.{idx}"] = _s(name)
        r[f"1.3.6.1.2.1.31.1.1.1.18.{idx}"] = _s("to access-sw2" if idx == 501 else "")
    r["1.3.6.1.2.1.17.1.4.1.2.1"] = _i(501)
    r["1.3.6.1.2.1.17.1.4.1.2.2"] = _i(502)
    # VLAN 20 uses FDB id 4, VLAN 10 uses FDB id 3
    r["1.3.6.1.2.1.17.7.1.4.2.1.3.0.10"] = ("66", "3")
    r["1.3.6.1.2.1.17.7.1.4.2.1.3.0.20"] = ("66", "4")
    fdb = [(4, PRINTER, 1, 3), (4, SERVER, 2, 3), (4, CORE_SELF, 2, 4)] + [(4, m, 1, 3) for m in PHONES]
    for fdb_id, mac, port, status in fdb:
        r[f"1.3.6.1.2.1.17.7.1.2.2.1.2.{fdb_id}.{_mac_idx(mac)}"] = _i(port)
        r[f"1.3.6.1.2.1.17.7.1.2.2.1.3.{fdb_id}.{_mac_idx(mac)}"] = _i(status)
    # LLDP: local port number 1 is ge-0/0/0 (matched by name, not by number)
    r["1.0.8802.1.1.2.1.3.7.1.3.1"] = _s("ge-0/0/0")
    r["1.0.8802.1.1.2.1.3.7.1.4.1"] = _s("ge-0/0/0")
    r["1.0.8802.1.1.2.1.4.1.1.7.0.1.1"] = _s("GigabitEthernet0/0/24")
    r["1.0.8802.1.1.2.1.4.1.1.9.0.1.1"] = _s("access-sw2")
    # ARP (IP-MIB ipNetToMediaPhysAddress): ifIndex.ip
    r["1.3.6.1.2.1.4.22.1.2.600.192.0.2.50"] = _x(PRINTER)
    r["1.3.6.1.2.1.4.22.1.2.600.192.0.2.60"] = _x(SERVER)
    return r


def access_sw2() -> dict[str, tuple[str, str]]:
    r: dict = {"1.3.6.1.2.1.1.5.0": _s("access-sw2")}
    ifaces = {6: ("GigabitEthernet0/0/1", "Room 204 printer"), 29: ("GigabitEthernet0/0/24", "uplink core-sw1")}
    for idx, (name, alias) in ifaces.items():
        r[f"1.3.6.1.2.1.2.2.1.2.{idx}"] = _s(name)
        r[f"1.3.6.1.2.1.31.1.1.1.1.{idx}"] = _s(name)
        r[f"1.3.6.1.2.1.31.1.1.1.18.{idx}"] = _s(alias)
    r["1.3.6.1.2.1.17.1.4.1.2.1"] = _i(6)
    r["1.3.6.1.2.1.17.1.4.1.2.24"] = _i(29)
    fdb = [(PRINTER, 1), (SERVER, 24)] + [(m, 24) for m in PHONES]
    for mac, port in fdb:
        r[f"1.3.6.1.2.1.17.4.3.1.2.{_mac_idx(mac)}"] = _i(port)
        r[f"1.3.6.1.2.1.17.4.3.1.3.{_mac_idx(mac)}"] = _i(3)
    # LLDP local port 24 -> no name match, falls back to bridge port 24 -> ifIndex 29
    r["1.0.8802.1.1.2.1.4.1.1.7.0.24.1"] = _s("ge-0/0/0")
    r["1.0.8802.1.1.2.1.4.1.1.9.0.24.1"] = _s("core-sw1")
    return r


DEVICES = {"core-sw1": core_sw1, "access-sw2": access_sw2}


def write_snmprec(directory: str) -> None:
    os.makedirs(directory, exist_ok=True)
    for name, build in DEVICES.items():
        rows = build()
        lines = [
            f"{oid}|{tag}|{value}"
            for oid, (tag, value) in sorted(rows.items(), key=lambda kv: tuple(int(x) for x in kv[0].split(".")))
        ]
        with open(os.path.join(directory, f"{name}.snmprec"), "w") as fh:
            fh.write("\n".join(lines) + "\n")


class DictWalker:
    """Answers walks from the same data without SNMP, for fast unit tests."""

    def __init__(self, name: str):
        self.rows = DEVICES[name]()

    def walk(self, base_oid: str, hex_strings: bool = False):
        base = tuple(int(x) for x in base_oid.split("."))
        out = []
        for oid, (tag, value) in sorted(self.rows.items(), key=lambda kv: tuple(int(x) for x in kv[0].split("."))):
            t = tuple(int(x) for x in oid.split("."))
            if t[: len(base)] != base:
                continue
            if tag == "4x":
                val: object = bytes.fromhex(value)
            elif tag in ("2", "66"):
                val = int(value)
            else:
                val = value
            out.append((t[len(base) :], val))
        return out
