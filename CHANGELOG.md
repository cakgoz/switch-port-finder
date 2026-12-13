# Changelog

## 0.1.0

- `find`: MAC or IP address to switch port, with VLAN, port description, MACs on the port and LLDP neighbours; picks the access port and marks uplinks.
- `port`: MAC addresses (and IPs from ARP) learned on one port.
- `collect`: save everything to a snapshot file and query it offline.
- SNMP v2c and v3 through net-snmp; secrets come from environment variables and never appear on the command line.
- Tests: unit tests, plus end-to-end tests over real SNMP against snmpsim.
