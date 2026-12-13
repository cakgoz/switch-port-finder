"""Search a snapshot (the collected tables of all devices) for a MAC, an IP or a port."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter


def normalise_mac(text: str) -> str | None:
    """Accept 00:11:22:33:44:55, 00-11-22-33-44-55, 0011.2233.4455, 0011-2233-4455 or 001122334455."""
    raw = text.strip()
    if not re.fullmatch(r"[0-9a-fA-F:.\-]+", raw):
        return None
    groups = re.split(r"[:.\-]", raw)
    if len(groups) == 1 and len(groups[0]) == 12:
        digits = groups[0]
    elif len(groups) == 3 and all(len(g) == 4 for g in groups):
        digits = "".join(groups)
    elif len(groups) == 6 and all(1 <= len(g) <= 2 for g in groups):
        digits = "".join(g.zfill(2) for g in groups)
    else:
        return None
    digits = digits.lower()
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def parse_query(text: str) -> tuple[str, str]:
    """Return ('mac', aa:bb:..) or ('ip', address). Raise ValueError otherwise."""
    try:
        return "ip", str(ipaddress.ip_address(text.strip()))
    except ValueError:
        pass
    mac = normalise_mac(text)
    if mac:
        return "mac", mac
    raise ValueError(f"'{text}' is neither a MAC address nor an IP address.")


def _port_label(dev: dict, ifindex: int | None, bridge_port: int | None) -> tuple[str, str]:
    if ifindex is not None:
        info = dev["interfaces"].get(str(ifindex))
        if info:
            return info["name"] or f"ifIndex {ifindex}", info.get("alias", "")
        return f"ifIndex {ifindex}", ""
    return f"bridge port {bridge_port}", ""


def _port_key(entry: dict) -> str:
    return str(entry["ifindex"]) if entry.get("ifindex") is not None else f"bp:{entry['bridge_port']}"


def find(snapshot: dict, query: str, uplink_threshold: int = 10) -> dict:
    """Find where a MAC (or the MAC behind an IP) is learned.

    A port counts as an uplink when it has an LLDP neighbour or carries more than
    `uplink_threshold` MAC addresses. The best match is the non-uplink port with the
    fewest MAC addresses.
    """
    kind, value = parse_query(query)
    devices = snapshot.get("devices", {})
    result: dict = {"query": query, "kind": kind, "macs": [], "arp": [], "sightings": [], "best": None, "notes": []}

    if kind == "ip":
        for dev in devices.values():
            for a in dev.get("arp", []):
                if a["ip"] == value:
                    result["arp"].append({"device": dev["name"], "ip": a["ip"], "mac": a["mac"]})
        macs = sorted({a["mac"] for a in result["arp"]})
        if not macs:
            arp_devices = [d["name"] for d in devices.values() if "arp" in d.get("roles", [])]
            if arp_devices:
                result["notes"].append(f"{value} is not in the ARP table of {', '.join(arp_devices)}.")
            else:
                result["notes"].append("No device has the 'arp' role, so IP addresses cannot be turned into MACs.")
            return result
    else:
        macs = [value]
        for dev in devices.values():
            for a in dev.get("arp", []):
                if a["mac"] == value:
                    result["arp"].append({"device": dev["name"], "ip": a["ip"], "mac": a["mac"]})
    result["macs"] = macs

    for dev in devices.values():
        counts = Counter(_port_key(e) for e in dev.get("fdb", []))
        lldp = dev.get("lldp", {})
        for e in dev.get("fdb", []):
            if e["mac"] not in macs:
                continue
            key = _port_key(e)
            port, alias = _port_label(dev, e.get("ifindex"), e.get("bridge_port"))
            neighbours = (
                [n["sys_name"] for n in lldp.get(key, []) if n.get("sys_name")] if e.get("ifindex") is not None else []
            )
            macs_on_port = counts[key]
            result["sightings"].append(
                {
                    "device": dev["name"],
                    "port": port,
                    "description": alias,
                    "vlan": e.get("vlan"),
                    "mac": e["mac"],
                    "macs_on_port": macs_on_port,
                    "lldp_neighbours": neighbours,
                    "uplink": bool(neighbours) or macs_on_port > uplink_threshold,
                }
            )

    result["sightings"].sort(
        key=lambda s: (s["uplink"], len(s["lldp_neighbours"]), s["macs_on_port"], s["device"], s["port"])
    )
    if not result["sightings"]:
        switches = [d["name"] for d in devices.values() if "switch" in d.get("roles", [])]
        result["notes"].append(
            "The MAC is not in the forwarding table of any switch "
            f"({', '.join(switches) or 'none configured'}). It may be idle (entries age out after a few minutes) "
            "or connected to a switch that is not in the config."
        )
    elif result["sightings"][0]["uplink"]:
        result["notes"].append(
            "The MAC was only seen on uplink ports. The device is probably behind a switch that is not in the config."
        )
    else:
        result["best"] = result["sightings"][0]
    for dev in devices.values():
        for err in dev.get("errors", []):
            result["notes"].append(f"{dev['name']}: {err}")
    return result


def port_contents(snapshot: dict, device: str, port: str) -> dict:
    """List the MAC addresses (and IPs from ARP) learned on one port."""
    devices = snapshot.get("devices", {})
    dev = devices.get(device) or next((d for d in devices.values() if d["name"].lower() == device.lower()), None)
    if dev is None:
        raise ValueError(f"Unknown device '{device}'. Known: {', '.join(devices) or 'none'}.")
    wanted = port.strip().lower()
    ifindexes = {
        int(k)
        for k, info in dev["interfaces"].items()
        if wanted in (info["name"].lower(), info["descr"].lower(), info.get("alias", "").lower())
    }
    if not ifindexes:
        raise ValueError(f"{dev['name']} has no port named '{port}'.")
    ip_by_mac: dict[str, list] = {}
    for d in devices.values():
        for a in d.get("arp", []):
            ip_by_mac.setdefault(a["mac"], []).append(a["ip"])
    entries = [
        {"mac": e["mac"], "vlan": e.get("vlan"), "ips": sorted(set(ip_by_mac.get(e["mac"], [])))}
        for e in dev.get("fdb", [])
        if e.get("ifindex") in ifindexes
    ]
    entries.sort(key=lambda e: (e["vlan"] is None, e["vlan"] or 0, e["mac"]))
    neighbours = [n for k in ifindexes for n in dev.get("lldp", {}).get(str(k), [])]
    first = dev["interfaces"][str(min(ifindexes))]
    return {
        "device": dev["name"],
        "port": first["name"],
        "description": first.get("alias", ""),
        "lldp_neighbours": neighbours,
        "entries": entries,
    }
