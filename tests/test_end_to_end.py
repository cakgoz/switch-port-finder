"""End-to-end over real SNMP: net-snmp's snmpbulkwalk against snmpsim playing two switches."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lab import PRINTER, write_snmprec  # noqa: E402

from switch_port_finder import cli  # noqa: E402

RESPONDER = shutil.which("snmpsim-command-responder")
pytestmark = pytest.mark.skipif(
    not RESPONDER or not shutil.which("snmpbulkwalk"),
    reason="needs snmpsim (pip install snmpsim) and net-snmp tools (apt install snmp)",
)


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def agent(tmp_path_factory):
    as_root = hasattr(os, "geteuid") and os.geteuid() == 0
    # snmpsim refuses to run as root and drops to 'nobody', who cannot enter pytest's private temp dir.
    data = Path(tempfile.mkdtemp(prefix="spf-snmprec-")) if as_root else tmp_path_factory.mktemp("snmprec")
    write_snmprec(str(data))
    port = free_udp_port()
    cache = data / "cache"
    cache.mkdir()
    cmd = [RESPONDER, f"--data-dir={data}", f"--cache-dir={cache}", f"--agent-udpv4-endpoint=127.0.0.1:{port}"]
    if as_root:
        os.chmod(data, 0o755)
        os.chmod(cache, 0o777)
        for f in data.glob("*.snmprec"):
            os.chmod(f, 0o644)
        cmd += ["--process-user=nobody", "--process-group=nogroup"]
    log = open(data / "snmpsim.log", "w")  # noqa: SIM115 - closed below
    proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    conf = data / "probe"
    conf.mkdir()
    (conf / "snmp.conf").write_text("defVersion 2c\ndefCommunity core-sw1\n")
    deadline = time.time() + 30
    while time.time() < deadline:
        r = subprocess.run(
            ["snmpget", "-m", "", "-t", "0.5", "-r", "0", f"127.0.0.1:{port}", "1.3.6.1.2.1.1.5.0"],
            capture_output=True,
            text=True,
            env={**os.environ, "SNMPCONFPATH": str(conf)},
        )
        if "core-sw1" in r.stdout:
            break
        time.sleep(0.5)
    else:
        proc.kill()
        log.close()
        tail = (data / "snmpsim.log").read_text()[-2000:]
        pytest.fail(f"snmpsim did not start:\n{tail}")
    yield port
    proc.terminate()
    proc.wait(10)
    log.close()
    if as_root:
        shutil.rmtree(data, ignore_errors=True)


def config(tmp_path, port, extra=""):
    p = tmp_path / "devices.toml"
    p.write_text(
        f"""
[snmp]
port = {port}
timeout = 1
retries = 0

[[device]]
name = "core-sw1"
host = "127.0.0.1"
roles = ["switch", "arp"]
[device.snmp]
community_env = "SPF_CORE"

[[device]]
name = "access-sw2"
host = "127.0.0.1"
[device.snmp]
community_env = "SPF_ACCESS"
{extra}
"""
    )
    return str(p)


@pytest.fixture
def env(monkeypatch):
    # snmpsim uses the data file name as the community
    monkeypatch.setenv("SPF_CORE", "core-sw1")
    monkeypatch.setenv("SPF_ACCESS", "access-sw2")
    monkeypatch.setenv("SPF_WRONG", "nobody-home")


def test_find_live(agent, tmp_path, env, capsys):
    rc = cli.main(["find", "192.0.2.50", "-c", config(tmp_path, agent), "--json"])
    result = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert result["macs"] == [PRINTER]
    assert result["best"]["device"] == "access-sw2"
    assert result["best"]["port"] == "GigabitEthernet0/0/1"
    assert result["best"]["description"] == "Room 204 printer"
    core = [s for s in result["sightings"] if s["device"] == "core-sw1"][0]
    assert core["vlan"] == 20 and core["lldp_neighbours"] == ["access-sw2"]


def test_collect_then_query_snapshot(agent, tmp_path, env, capsys):
    snap = tmp_path / "snap.json"
    assert cli.main(["collect", "-c", config(tmp_path, agent), "-o", str(snap)]) == 0
    out = capsys.readouterr().out
    assert "core-sw1: 14 MAC entries, 2 ARP entries, ok" in out
    assert cli.main(["port", "core-sw1", "ge-0/0/1", "-s", str(snap)]) == 0
    assert "00:aa:bb:cc:dd:01  VLAN 20  192.0.2.60" in capsys.readouterr().out


def test_wrong_community_is_reported_not_fatal(agent, tmp_path, env, capsys):
    extra = """
[[device]]
name = "ghost"
host = "127.0.0.1"
[device.snmp]
community_env = "SPF_WRONG"
"""
    rc = cli.main(["find", PRINTER, "-c", config(tmp_path, agent, extra)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Found on:   access-sw2  GigabitEthernet0/0/1" in out
    assert "Note: ghost: sysName:" in out


def test_no_secret_on_command_line(agent, tmp_path, env, monkeypatch):
    seen = []
    real_run = subprocess.run

    def spy(args, **kw):
        seen.append(list(args))
        return real_run(args, **kw)

    monkeypatch.setattr("switch_port_finder.snmp.subprocess.run", spy)
    assert cli.main(["find", PRINTER, "-c", config(tmp_path, agent)]) == 0
    assert seen and all("core-sw1" not in a and "access-sw2" not in a for args in seen for a in args)
