"""Collect the tables we need from one device into a plain, JSON-friendly dict."""

from __future__ import annotations

import ipaddress
from typing import Protocol

from .snmp import Row, SnmpError

SYS_NAME = "1.3.6.1.2.1.1.5"
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
IF_ALIAS = "1.3.6.1.2.1.31.1.1.1.18"
BASE_PORT_IFINDEX = "1.3.6.1.2.1.17.1.4.1.2"  # BRIDGE-MIB dot1dBasePortIfIndex
Q_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"  # Q-BRIDGE-MIB dot1qTpFdbPort
Q_FDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.3"  # dot1qTpFdbStatus
Q_VLAN_FDB_ID = "1.3.6.1.2.1.17.7.1.4.2.1.3"  # dot1qVlanFdbId
D_FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"  # BRIDGE-MIB dot1dTpFdbPort
D_FDB_STATUS = "1.3.6.1.2.1.17.4.3.1.3"  # dot1dTpFdbStatus
LLDP_LOC_PORT_ID = "1.0.8802.1.1.2.1.3.7.1.3"
LLDP_LOC_PORT_DESC = "1.0.8802.1.1.2.1.3.7.1.4"
LLDP_REM_PORT_ID = "1.0.8802.1.1.2.1.4.1.1.7"
LLDP_REM_SYS_NAME = "1.0.8802.1.1.2.1.4.1.1.9"
ARP_V4 = "1.3.6.1.2.1.4.22.1.2"  # IP-MIB ipNetToMediaPhysAddress
ARP_PHYS = "1.3.6.1.2.1.4.35.1.4"  # IP-MIB ipNetToPhysicalPhysAddress

FDB_SELF = 4  # "self": the switch's own MAC, not a learned station


class Walker(Protocol):
    def walk(self, base_oid: str, hex_strings: bool = False) -> list[Row]: ...


def mac_str(value: object) -> str | None:
    """Turn 6 raw bytes into aa:bb:cc:dd:ee:ff."""
    if isinstance(value, (bytes, bytearray)) and len(value) == 6:
        return ":".join(f"{b:02x}" for b in value)
    return None


def _text(value: object) -> str:
    if isinstance(value, (bytes, bytearray)):
        try:
            text = bytes(value).decode("utf-8")
            if text.isprintable():
                return text
        except UnicodeDecodeError:
            pass
        return ":".join(f"{b:02x}" for b in value)
    return str(value)


def collect_device(name: str, host: str, roles: list[str], walker: Walker) -> dict:
    """Read everything we need from one device. Missing tables are noted, not fatal."""
    dev: dict = {
        "name": name,
        "host": host,
        "roles": list(roles),
        "sys_name": "",
        "interfaces": {},
        "fdb": [],
        "lldp": {},
        "arp": [],
        "errors": [],
    }

    def walk(oid: str, hex_strings: bool = False, label: str = "") -> list[Row]:
        try:
            return walker.walk(oid, hex_strings=hex_strings)
        except SnmpError as exc:
            dev["errors"].append(f"{label or oid}: {exc}")
            return []

    rows = walk(SYS_NAME, label="sysName")
    if rows:
        dev["sys_name"] = _text(rows[0][1])
    if dev["errors"]:
        return dev  # the device did not answer at all; do not wait for every table to time out

    ifaces: dict[int, dict] = {}
    for idx, val in walk(IF_DESCR, label="ifDescr"):
        ifaces.setdefault(idx[0], {"name": "", "descr": "", "alias": ""})["descr"] = _text(val)
    for idx, val in walk(IF_NAME, label="ifName"):
        ifaces.setdefault(idx[0], {"name": "", "descr": "", "alias": ""})["name"] = _text(val)
    for idx, val in walk(IF_ALIAS, label="ifAlias"):
        ifaces.setdefault(idx[0], {"name": "", "descr": "", "alias": ""})["alias"] = _text(val)
    for info in ifaces.values():
        info["name"] = info["name"] or info["descr"]
    dev["interfaces"] = {str(k): v for k, v in sorted(ifaces.items())}

    if "switch" in roles:
        bridge_ports = {idx[0]: int(val) for idx, val in walk(BASE_PORT_IFINDEX, label="dot1dBasePortIfIndex")}
        dev["fdb"] = _collect_fdb(walk, bridge_ports)
        dev["lldp"] = _collect_lldp(walk, ifaces, bridge_ports)

    if "arp" in roles:
        dev["arp"] = _collect_arp(walk)
    return dev


def _collect_fdb(walk, bridge_ports: dict[int, int]) -> list[dict]:
    entries: list[dict] = []
    q_ports = walk(Q_FDB_PORT, label="dot1qTpFdbPort")
    if q_ports:
        status = {idx: val for idx, val in walk(Q_FDB_STATUS, label="dot1qTpFdbStatus")}
        fdb_to_vlan: dict[int, int] = {}
        for idx, val in walk(Q_VLAN_FDB_ID, label="dot1qVlanFdbId"):
            if len(idx) >= 2 and isinstance(val, int):
                fdb_to_vlan.setdefault(val, idx[1])  # index is timeMark.vlanId
        for idx, port in q_ports:
            if len(idx) != 7 or not isinstance(port, int) or port == 0:
                continue
            if status.get(idx) == FDB_SELF:
                continue
            fdb_id, mac = idx[0], ":".join(f"{b:02x}" for b in idx[1:])
            entries.append(
                {
                    "mac": mac,
                    "vlan": fdb_to_vlan.get(fdb_id, fdb_id if not fdb_to_vlan else None),
                    "bridge_port": port,
                    "ifindex": bridge_ports.get(port),
                }
            )
        return entries

    d_ports = walk(D_FDB_PORT, label="dot1dTpFdbPort")
    status = {idx: val for idx, val in walk(D_FDB_STATUS, label="dot1dTpFdbStatus")} if d_ports else {}
    for idx, port in d_ports:
        if len(idx) != 6 or not isinstance(port, int) or port == 0:
            continue
        if status.get(idx) == FDB_SELF:
            continue
        entries.append(
            {
                "mac": ":".join(f"{b:02x}" for b in idx),
                "vlan": None,
                "bridge_port": port,
                "ifindex": bridge_ports.get(port),
            }
        )
    return entries


def _collect_lldp(walk, ifaces: dict[int, dict], bridge_ports: dict[int, int]) -> dict:
    remote = walk(LLDP_REM_SYS_NAME, label="lldpRemSysName")
    if not remote:
        return {}
    rem_port = {idx: _text(val) for idx, val in walk(LLDP_REM_PORT_ID, label="lldpRemPortId")}
    loc_id = {idx[0]: _text(val) for idx, val in walk(LLDP_LOC_PORT_ID, label="lldpLocPortId")}
    loc_desc = {idx[0]: _text(val) for idx, val in walk(LLDP_LOC_PORT_DESC, label="lldpLocPortDesc")}
    by_name: dict[str, int] = {}
    for ifindex, info in ifaces.items():
        for key in (info["name"], info["descr"]):
            if key:
                by_name.setdefault(key, ifindex)

    def local_ifindex(port_num: int) -> int | None:
        # The LLDP port number is vendor specific; match by name first.
        for candidate in (loc_desc.get(port_num), loc_id.get(port_num)):
            if candidate and candidate in by_name:
                return by_name[candidate]
        if port_num in ifaces:
            return port_num
        return bridge_ports.get(port_num)

    neighbours: dict[str, list] = {}
    for idx, val in remote:
        if len(idx) < 3:
            continue
        port_num = idx[1]
        ifindex = local_ifindex(port_num)
        key = str(ifindex) if ifindex is not None else f"lldp-port-{port_num}"
        neighbours.setdefault(key, []).append({"sys_name": _text(val), "port_id": rem_port.get(idx, "")})
    return neighbours


def _collect_arp(walk) -> list[dict]:
    entries: list[dict] = []
    for idx, val in walk(ARP_V4, hex_strings=True, label="ipNetToMediaPhysAddress"):
        mac = mac_str(val)
        if mac and len(idx) == 5:
            entries.append({"ip": ".".join(str(x) for x in idx[1:]), "mac": mac, "ifindex": idx[0]})
    if entries:
        return entries
    for idx, val in walk(ARP_PHYS, hex_strings=True, label="ipNetToPhysicalPhysAddress"):
        mac = mac_str(val)
        if not mac or len(idx) < 3:
            continue
        ifindex, addr_type, length, addr = idx[0], idx[1], idx[2], idx[3:]
        try:
            if addr_type == 1 and length == 4 and len(addr) == 4:
                ip = str(ipaddress.IPv4Address(bytes(addr)))
            elif addr_type == 2 and length == 16 and len(addr) == 16:
                ip = str(ipaddress.IPv6Address(bytes(addr)))
            else:
                continue
        except ValueError:
            continue
        entries.append({"ip": ip, "mac": mac, "ifindex": ifindex})
    return entries
