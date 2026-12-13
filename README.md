# switch-port-finder

[![tests](https://github.com/cakgoz/switch-port-finder/actions/workflows/ci.yml/badge.svg)](https://github.com/cakgoz/switch-port-finder/actions/workflows/ci.yml)

"Which switch port is 192.0.2.50 plugged into?" answered in seconds, over SNMP,
for switches from any vendor that implements the standard bridge MIBs.

```console
$ switch-port-finder find 192.0.2.50 -c devices.toml
MAC 00:11:22:33:44:55  (IP 192.0.2.50)
Found on:   access-sw2  GigabitEthernet0/0/1  "Room 204 printer"  (1 MAC on this port)
Also seen on:
  core-sw1  ge-0/0/0  "to access-sw2"  VLAN 20  (uplink to access-sw2; 13 MACs on this port)
```

Türkçe özet: [README.tr.md](README.tr.md)

## Why

Big tools such as Netdisco or a full NMS do this and much more, but need a database,
a web server and time to set up. Many small scripts exist, but most are tied to one
vendor or scrape CLI output. This is one small Python package with no dependencies
beyond the standard library and the net-snmp command line tools:

- **Multi-vendor**: standard MIBs only (BRIDGE-MIB, Q-BRIDGE-MIB, LLDP-MIB, IP-MIB, IF-MIB).
- **Finds the access port**, not just "somewhere": ports with an LLDP neighbour or many MACs
  are marked as uplinks, and the quiet edge port wins.
- **IP or MAC** in any common format (`00:11:22:33:44:55`, `0011.2233.4455`, `0011-2233-4455`, `001122334455`).
  IPs are turned into MACs from the ARP table of a router, core switch or firewall.
- **VLAN-aware**: maps Q-BRIDGE FDB ids to real VLAN ids (they differ on Junos, for example).
- **Snapshots**: `collect` once, then query the saved JSON as often as you like, offline.
- **Secrets stay out of files and the process list**: the config names environment variables;
  the community or SNMPv3 pass phrases go to a private temporary `snmp.conf`, never to the command line.
- SNMP v2c and v3.

## Install

```bash
sudo apt install snmp          # net-snmp tools (snmpbulkwalk); macOS: brew install net-snmp
pip install git+https://github.com/cakgoz/switch-port-finder
```

Python 3.11 or newer.

## Configure

Copy [`examples/devices.toml`](examples/devices.toml) and list your switches. Give `roles = ["switch", "arp"]`
to the device that routes your VLANs (core switch, router or firewall) so IP addresses can be looked up.

```toml
[snmp]
version = "2c"
community_env = "SNMP_COMMUNITY"   # the community itself is read from this environment variable

[[device]]
name = "core-sw1"
host = "192.0.2.1"
roles = ["switch", "arp"]

[[device]]
name = "access-sw2"
host = "192.0.2.2"
```

```bash
read -s -p "SNMP community: " SNMP_COMMUNITY; echo; export SNMP_COMMUNITY
```

Use a read-only SNMP community or an SNMPv3 user, and allow it only from the machine that runs this tool.

## Use

```bash
# Ask the devices now
switch-port-finder find 192.0.2.50 -c devices.toml
switch-port-finder find 0011.2233.4455 -c devices.toml --json

# What is on a port?
switch-port-finder port access-sw2 GigabitEthernet0/0/1 -c devices.toml

# Collect once, query many times (fast, and works without network access)
switch-port-finder collect -c devices.toml -o snapshot.json
switch-port-finder find 192.0.2.50 -s snapshot.json
```

Exit codes: `0` found, `1` not found, `2` error (bad input or config). `collect` also returns `2` when no device answered.

## How it decides

1. An IP address is looked up in the ARP tables of devices with the `arp` role.
2. Every `switch` device is asked for its forwarding table (Q-BRIDGE-MIB, falling back to BRIDGE-MIB),
   bridge port to interface mapping, interface names and descriptions, and LLDP neighbours.
3. Each port where the MAC is learned is a *sighting*. A sighting is an **uplink** if the port has an
   LLDP neighbour or carries more than `--uplink-threshold` MACs (default 10).
4. The best match is the non-uplink sighting with the fewest MACs. If the MAC is only seen on uplinks,
   the tool says so: the device is probably behind a switch that is not in your config.

Forwarding entries age out (often after 5 minutes of silence), so a sleeping device may not be found.
Ping it first if needed.

## Vendor notes

The tool reads standard MIBs only. It is tested against simulated devices that mimic the table layouts below;
real-world reports are welcome.

| Vendor | Notes |
|---|---|
| Juniper (EX/QFX, ELS) | Q-BRIDGE-MIB with FDB ids that differ from VLAN ids; handled through `dot1qVlanFdbId`. |
| Huawei (S series) | BRIDGE-MIB / Q-BRIDGE-MIB. Make sure the SNMP view includes the bridge and LLDP MIBs. |
| Arista, Aruba, HPE, Dell, MikroTik | Expected to work through Q-BRIDGE-MIB or BRIDGE-MIB. |
| Cisco IOS (Catalyst) | Exposes the forwarding table per VLAN through community indexing (`community@vlan`). **Not supported yet**; only VLAN 1 is visible. |

## Development

```bash
sudo apt install snmp
pip install -e . pytest snmpsim cryptography ruff
python -m pytest -q
```

The end-to-end tests start [snmpsim](https://github.com/lextudio/snmpsim) playing two switches
(a Junos-style core with Q-BRIDGE, LLDP and ARP, and a Huawei-style access switch with BRIDGE-MIB only)
and run the real CLI against it over UDP. They also check that no community appears on any command line.

## License

MIT
