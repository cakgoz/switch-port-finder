"""Command line: collect, find, port."""

from __future__ import annotations

import argparse
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from .collect import collect_device
from .config import ConfigError, DeviceConfig, load_config
from .finder import find, port_contents
from .snmp import NetSnmpWalker, SnmpError


def collect_all(devices: list[DeviceConfig], workers: int = 8) -> dict:
    def one(dc: DeviceConfig) -> dict:
        try:
            with NetSnmpWalker(
                host=dc.host, credentials=dc.credentials, port=dc.port, timeout=dc.timeout, retries=dc.retries
            ) as w:
                return collect_device(dc.name, dc.host, dc.roles, w)
        except SnmpError as exc:
            return {
                "name": dc.name,
                "host": dc.host,
                "roles": dc.roles,
                "sys_name": "",
                "interfaces": {},
                "fdb": [],
                "lldp": {},
                "arp": [],
                "errors": [str(exc)],
            }

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        results = list(pool.map(one, devices))
    return {
        "tool": "switch-port-finder",
        "version": __version__,
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "devices": {d["name"]: d for d in results},
    }


def _load_snapshot(args) -> dict:
    if args.snapshot:
        with open(args.snapshot, encoding="utf-8") as fh:
            return json.load(fh)
    if not args.config:
        raise ConfigError("Give --config (ask the devices now) or --snapshot (use a saved collection).")
    snap = collect_all(load_config(args.config), args.workers)
    if getattr(args, "save", None):
        _write_json(args.save, snap)
    return snap


def _write_json(path: str, data: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=False)
        fh.write("\n")


def _fmt_sighting(s: dict) -> str:
    parts = [f"{s['device']}  {s['port']}"]
    if s["description"]:
        parts.append(f'"{s["description"]}"')
    if s["vlan"] is not None:
        parts.append(f"VLAN {s['vlan']}")
    extra = f"{s['macs_on_port']} MAC{'s' if s['macs_on_port'] != 1 else ''} on this port"
    if s["lldp_neighbours"]:
        extra = f"uplink to {', '.join(s['lldp_neighbours'])}; " + extra
    elif s["uplink"]:
        extra = "probably an uplink; " + extra
    return "  ".join(parts) + f"  ({extra})"


def print_find(result: dict, out=None) -> None:
    out = out or sys.stdout
    for mac in result["macs"] or ([result["query"]] if result["kind"] == "mac" else []):
        ips = sorted({a["ip"] for a in result["arp"] if a["mac"] == mac})
        print(f"MAC {mac}" + (f"  (IP {', '.join(ips)})" if ips else ""), file=out)
    if result["best"]:
        print(f"Found on:   {_fmt_sighting(result['best'])}", file=out)
    others = [s for s in result["sightings"] if s is not result["best"]]
    if others:
        print("Also seen on:", file=out)
        for s in others:
            print(f"  {_fmt_sighting(s)}", file=out)
    for note in result["notes"]:
        print(f"Note: {note}", file=out)


def print_port(result: dict, out=None) -> None:
    out = out or sys.stdout
    title = f"{result['device']}  {result['port']}"
    if result["description"]:
        title += f'  "{result["description"]}"'
    print(title, file=out)
    for n in result["lldp_neighbours"]:
        print(f"  LLDP neighbour: {n['sys_name']} {n.get('port_id', '')}".rstrip(), file=out)
    if not result["entries"]:
        print("  No MAC addresses learned on this port.", file=out)
    for e in result["entries"]:
        vlan = f"VLAN {e['vlan']}" if e["vlan"] is not None else "VLAN ?"
        ips = f"  {', '.join(e['ips'])}" if e["ips"] else ""
        print(f"  {e['mac']}  {vlan}{ips}", file=out)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="switch-port-finder",
        description="Find which switch port a MAC or IP address is on, using SNMP (BRIDGE-MIB, Q-BRIDGE-MIB, LLDP-MIB, IP-MIB).",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def source(sp, allow_save=True):
        sp.add_argument("-c", "--config", help="TOML config with the devices (ask them now)")
        sp.add_argument("-s", "--snapshot", help="use a snapshot saved by 'collect' instead of asking the devices")
        if allow_save:
            sp.add_argument("--save", metavar="FILE", help="also save what was collected, for later --snapshot use")
        sp.add_argument("--workers", type=int, default=8, help="devices asked at the same time (default 8)")
        sp.add_argument("--json", action="store_true", help="print JSON")

    c = sub.add_parser("collect", help="read all devices and save a snapshot file")
    c.add_argument("-c", "--config", required=True)
    c.add_argument("-o", "--output", required=True, help="snapshot file to write")
    c.add_argument("--workers", type=int, default=8)

    f = sub.add_parser("find", help="find the port of a MAC or IP address")
    f.add_argument("address", help="MAC (any common format) or IP address")
    f.add_argument("--uplink-threshold", type=int, default=10, help="ports with more MACs than this count as uplinks")
    source(f)

    pt = sub.add_parser("port", help="list the MAC addresses (and IPs) on one switch port")
    pt.add_argument("device")
    pt.add_argument("port", help="interface name, e.g. ge-0/0/12 or GigabitEthernet0/0/1")
    source(pt)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "collect":
            snap = collect_all(load_config(args.config), args.workers)
            _write_json(args.output, snap)
            for d in snap["devices"].values():
                state = "ok" if not d["errors"] else f"{len(d['errors'])} problem(s): {d['errors'][0]}"
                print(f"{d['name']}: {len(d['fdb'])} MAC entries, {len(d['arp'])} ARP entries, {state}")
            print(f"Saved to {args.output}")
            return 0 if any(not d["errors"] for d in snap["devices"].values()) else 2
        snap = _load_snapshot(args)
        if args.command == "find":
            result = find(snap, args.address, args.uplink_threshold)
            if args.json:
                print(json.dumps(result, indent=1, ensure_ascii=False))
            else:
                print_find(result)
            return 0 if result["sightings"] else 1
        result = port_contents(snap, args.device, args.port)
        if args.json:
            print(json.dumps(result, indent=1, ensure_ascii=False))
        else:
            print_port(result)
        return 0
    except (ConfigError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
