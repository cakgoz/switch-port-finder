import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lab import PRINTER, SERVER, DictWalker  # noqa: E402

from switch_port_finder import cli  # noqa: E402
from switch_port_finder.collect import collect_device  # noqa: E402
from switch_port_finder.config import ConfigError, load_config  # noqa: E402
from switch_port_finder.finder import find, normalise_mac, parse_query, port_contents  # noqa: E402
from switch_port_finder.snmp import SnmpCredentials, SnmpError, parse_walk_output  # noqa: E402


def lab_snapshot() -> dict:
    return {
        "devices": {
            "core-sw1": collect_device("core-sw1", "192.0.2.1", ["switch", "arp"], DictWalker("core-sw1")),
            "access-sw2": collect_device("access-sw2", "192.0.2.2", ["switch"], DictWalker("access-sw2")),
        }
    }


# ------------------------------------------------------------- parsing


def test_parse_walk_output():
    text = "\n".join(
        [
            '.1.3.6.1.2.1.31.1.1.1.1.501 = STRING: "ge-0/0/0"',
            '.1.3.6.1.2.1.31.1.1.1.1.502 = STRING: "say \\"hi\\""',
            ".1.3.6.1.2.1.31.1.1.1.1.503 = STRING: plain",
            '.1.3.6.1.2.1.31.1.1.1.1.504 = ""',
            ".1.3.6.1.2.1.31.1.1.1.1.505 = No Such Instance currently exists at this OID",
            ".1.3.6.1.2.1.31.1.1.1.2.1 = INTEGER: 7",  # outside the base, ignored
        ]
    )
    rows = parse_walk_output(text, "1.3.6.1.2.1.31.1.1.1.1")
    assert rows == [((501,), "ge-0/0/0"), ((502,), 'say "hi"'), ((503,), "plain"), ((504,), "")]


def test_parse_hex_int_and_multiline():
    text = "\n".join(
        [
            ".1.3.6.1.2.1.4.22.1.2.600.192.0.2.50 = Hex-STRING: 00 11 22 33 44 55 ",
            ".1.3.6.1.2.1.17.1.4.1.2.1 = INTEGER: 501",
            '.1.3.6.1.2.1.31.1.1.1.18.1 = STRING: "first line',
            'second line"',
        ]
    )
    assert parse_walk_output(text, "1.3.6.1.2.1.4.22.1.2") == [((600, 192, 0, 2, 50), bytes.fromhex("001122334455"))]
    assert parse_walk_output(text, "1.3.6.1.2.1.17.1.4.1.2") == [((1,), 501)]
    assert parse_walk_output(text, "1.3.6.1.2.1.31.1.1.1.18") == [((1,), "first line\nsecond line")]


def test_snmp_conf_lines_keep_secrets_off_the_command_line():
    assert SnmpCredentials(version="2c", community="pub lic").conf_lines() == [
        "defVersion 2c",
        'defCommunity "pub lic"',
    ]
    v3 = SnmpCredentials(version="3", user="mon", auth_password="a1", priv_password="p1").conf_lines()
    assert "defSecurityLevel authPriv" in v3 and "defAuthPassphrase a1" in v3 and "defPrivPassphrase p1" in v3
    with pytest.raises(SnmpError):
        SnmpCredentials(version="2c").conf_lines()
    with pytest.raises(SnmpError):
        SnmpCredentials(version="2c", community="a\nb").conf_lines()


# ------------------------------------------------------------- queries


@pytest.mark.parametrize(
    "text",
    ["00:11:22:33:44:55", "00-11-22-33-44-55", "0011.2233.4455", "0011-2233-4455", "001122334455", "0:11:22:33:44:55"],
)
def test_normalise_mac(text):
    assert normalise_mac(text) == PRINTER


@pytest.mark.parametrize(
    "text", ["00:11:22:33:44", "0011.2233.445", "zz:11:22:33:44:55", "00:11:22:33:44:55:66", "001.122.334.455"]
)
def test_normalise_mac_rejects(text):
    assert normalise_mac(text) is None


def test_parse_query():
    assert parse_query("192.0.2.50") == ("ip", "192.0.2.50")
    assert parse_query("2001:db8::1") == ("ip", "2001:db8::1")
    assert parse_query("0011.2233.4455") == ("mac", PRINTER)
    with pytest.raises(ValueError):
        parse_query("printer")


# ------------------------------------------------------------- collection


def test_collect_core():
    dev = lab_snapshot()["devices"]["core-sw1"]
    assert dev["sys_name"] == "core-sw1" and dev["errors"] == []
    macs = {e["mac"]: e for e in dev["fdb"]}
    assert "00:aa:bb:cc:dd:ff" not in macs  # the switch's own MAC (status self) is skipped
    assert macs[PRINTER]["vlan"] == 20 and macs[PRINTER]["ifindex"] == 501  # FDB id 4 -> VLAN 20
    assert dev["lldp"]["501"][0]["sys_name"] == "access-sw2"  # matched by port name
    assert {a["ip"] for a in dev["arp"]} == {"192.0.2.50", "192.0.2.60"}


def test_collect_access_dot1d_and_lldp_fallback():
    dev = lab_snapshot()["devices"]["access-sw2"]
    macs = {e["mac"]: e for e in dev["fdb"]}
    assert macs[PRINTER]["ifindex"] == 6 and macs[PRINTER]["vlan"] is None
    assert dev["lldp"]["29"][0]["sys_name"] == "core-sw1"  # local port 24 -> bridge port 24 -> ifIndex 29
    assert dev["arp"] == []  # no 'arp' role


def test_collect_records_dead_device():
    class Dead:
        def walk(self, oid, hex_strings=False):
            raise SnmpError("192.0.2.9: Timeout: No Response from 192.0.2.9")

    dev = collect_device("gone", "192.0.2.9", ["switch"], Dead())
    assert len(dev["errors"]) == 1 and dev["fdb"] == []


# ------------------------------------------------------------- finding


def test_find_by_ip():
    r = find(lab_snapshot(), "192.0.2.50")
    assert r["macs"] == [PRINTER]
    assert r["best"]["device"] == "access-sw2" and r["best"]["port"] == "GigabitEthernet0/0/1"
    assert r["best"]["description"] == "Room 204 printer" and r["best"]["macs_on_port"] == 1
    uplink = [s for s in r["sightings"] if s["device"] == "core-sw1"][0]
    assert uplink["uplink"] and uplink["lldp_neighbours"] == ["access-sw2"] and uplink["vlan"] == 20


def test_find_by_mac_server_on_core():
    r = find(lab_snapshot(), "00aa.bbcc.dd01")
    assert r["best"]["device"] == "core-sw1" and r["best"]["port"] == "ge-0/0/1"
    assert [a["ip"] for a in r["arp"]] == ["192.0.2.60"]
    # access-sw2 sees it on its uplink, which has an LLDP neighbour
    assert r["sightings"][-1]["device"] == "access-sw2" and r["sightings"][-1]["uplink"]


def test_find_unknown_ip_and_mac():
    r = find(lab_snapshot(), "192.0.2.99")
    assert r["sightings"] == [] and "not in the ARP table of core-sw1" in r["notes"][0]
    r = find(lab_snapshot(), "02:00:00:00:00:01")
    assert r["best"] is None and "not in the forwarding table" in r["notes"][0]


def test_find_only_on_uplink():
    snap = lab_snapshot()
    del snap["devices"]["access-sw2"]
    r = find(snap, PRINTER)
    assert r["best"] is None and "only seen on uplink" in r["notes"][0]


def test_port_contents():
    r = port_contents(lab_snapshot(), "core-sw1", "ge-0/0/1")
    assert [e["mac"] for e in r["entries"]] == [SERVER]
    assert r["entries"][0]["ips"] == ["192.0.2.60"]
    r = port_contents(lab_snapshot(), "ACCESS-SW2", "uplink core-sw1")  # by description too
    assert r["port"] == "GigabitEthernet0/0/24" and r["lldp_neighbours"][0]["sys_name"] == "core-sw1"
    with pytest.raises(ValueError):
        port_contents(lab_snapshot(), "core-sw1", "xe-9/9/9")
    with pytest.raises(ValueError):
        port_contents(lab_snapshot(), "nope", "ge-0/0/1")


# ------------------------------------------------------------- config


def write(tmp_path, text):
    p = tmp_path / "c.toml"
    p.write_text(text)
    return str(p)


def test_config_v2c_and_v3(tmp_path):
    path = write(
        tmp_path,
        """
[snmp]
community_env = "MY_COMMUNITY"

[[device]]
name = "core-sw1"
host = "192.0.2.1"
roles = ["switch", "arp"]

[[device]]
name = "access-sw2"
host = "192.0.2.2"
[device.snmp]
version = "3"
user = "monitor"
auth_password_env = "A"
priv_password_env = "P"
""",
    )
    devs = load_config(path, env={"MY_COMMUNITY": "c0mm", "A": "aaaa1111", "P": "pppp1111"})
    assert devs[0].credentials.community == "c0mm" and devs[0].roles == ["switch", "arp"]
    assert devs[1].credentials.user == "monitor" and devs[1].credentials.priv_password == "pppp1111"
    assert devs[1].roles == ["switch"]


@pytest.mark.parametrize(
    "text,msg",
    [
        ('[[device]]\nname="a"\nhost="h"', "SNMP_COMMUNITY, which is not set"),
        ('[snmp]\ncommunity="public"\n[[device]]\nname="a"\nhost="h"', "Do not put secrets"),
        ('[[device]]\nname="a"\nhost="h"\nroles=["router"]', "roles must be"),
        ('[[device]]\nname="a"', "needs a name and a host"),
        ("", "no [[device]]"),
        ("[[device", "not valid TOML"),
    ],
)
def test_config_errors(tmp_path, text, msg):
    with pytest.raises(ConfigError) as err:
        load_config(write(tmp_path, text), env={})
    assert msg in str(err.value)


# ------------------------------------------------------------- CLI on a snapshot


def test_cli_find_and_port_from_snapshot(tmp_path, capsys):
    snap = tmp_path / "snap.json"
    snap.write_text(json.dumps(lab_snapshot()))
    assert cli.main(["find", "192.0.2.50", "-s", str(snap)]) == 0
    out = capsys.readouterr().out
    assert "MAC 00:11:22:33:44:55  (IP 192.0.2.50)" in out
    assert 'Found on:   access-sw2  GigabitEthernet0/0/1  "Room 204 printer"  (1 MAC on this port)' in out
    assert "uplink to access-sw2" in out

    assert cli.main(["find", "02:00:00:00:00:01", "-s", str(snap), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["best"] is None

    assert cli.main(["port", "core-sw1", "ge-0/0/1", "-s", str(snap)]) == 0
    assert "00:aa:bb:cc:dd:01  VLAN 20  192.0.2.60" in capsys.readouterr().out

    assert cli.main(["find", "not-an-address", "-s", str(snap)]) == 2
    assert "neither a MAC" in capsys.readouterr().err
