"""Read SNMP tables with the net-snmp command line tools (snmpbulkwalk).

Secrets never appear on the command line: the community or SNMPv3 pass
phrases are written to a private, temporary snmp.conf that only this
process can read, and net-snmp is pointed at it with SNMPCONFPATH.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field

# A walk result: list of (index, value). The index is the part of the OID after
# the walked base, as a tuple of ints. The value is int, str or bytes.
Row = tuple[tuple[int, ...], object]


class SnmpError(RuntimeError):
    pass


@dataclass
class SnmpCredentials:
    version: str = "2c"  # "1", "2c" or "3"
    community: str = ""
    user: str = ""
    level: str = "authPriv"  # noAuthNoPriv, authNoPriv, authPriv
    auth_protocol: str = "SHA"
    auth_password: str = ""
    priv_protocol: str = "AES"
    priv_password: str = ""

    def conf_lines(self) -> list[str]:
        v = self.version.lower().lstrip("v")
        if v in ("1", "2c"):
            if not self.community:
                raise SnmpError("No SNMP community is set (check the environment variable named in the config).")
            return [f"defVersion {v}", f"defCommunity {_conf_value(self.community)}"]
        if v == "3":
            if not self.user:
                raise SnmpError("SNMPv3 needs a user.")
            lines = ["defVersion 3", f"defSecurityName {_conf_value(self.user)}", f"defSecurityLevel {self.level}"]
            if self.level in ("authNoPriv", "authPriv"):
                if not self.auth_password:
                    raise SnmpError("SNMPv3 auth pass phrase is empty.")
                lines += [f"defAuthType {self.auth_protocol}", f"defAuthPassphrase {_conf_value(self.auth_password)}"]
            if self.level == "authPriv":
                if not self.priv_password:
                    raise SnmpError("SNMPv3 privacy pass phrase is empty.")
                lines += [f"defPrivType {self.priv_protocol}", f"defPrivPassphrase {_conf_value(self.priv_password)}"]
            return lines
        raise SnmpError(f"Unknown SNMP version '{self.version}'.")


def _conf_value(value: str) -> str:
    if any(c in value for c in "\n\r"):
        raise SnmpError("SNMP secrets may not contain line breaks.")
    # snmp.conf takes the rest of the line; quote it so spaces survive.
    if any(c.isspace() for c in value) or value.startswith('"'):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return value


@dataclass
class NetSnmpWalker:
    host: str
    credentials: SnmpCredentials
    port: int = 161
    timeout: float = 2.0
    retries: int = 1
    max_repetitions: int = 25
    walk_timeout: float = 300.0  # upper limit for one table walk
    command: str = "snmpbulkwalk"
    _confdir: str = field(default="", init=False, repr=False)

    def __post_init__(self) -> None:
        if not shutil.which(self.command):
            raise SnmpError(
                f"'{self.command}' was not found. Install the net-snmp tools (Debian/Ubuntu: apt install snmp)."
            )

    def __enter__(self) -> NetSnmpWalker:
        self._confdir = tempfile.mkdtemp(prefix="spf-snmp-")
        path = os.path.join(self._confdir, "snmp.conf")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(self.credentials.conf_lines()) + "\n")
        return self

    def __exit__(self, *exc) -> None:
        if self._confdir:
            shutil.rmtree(self._confdir, ignore_errors=True)
            self._confdir = ""

    def walk(self, base_oid: str, hex_strings: bool = False) -> list[Row]:
        if not self._confdir:
            raise SnmpError("Use the walker inside a 'with' block.")
        target = f"udp:[{self.host}]:{self.port}" if ":" in self.host else f"udp:{self.host}:{self.port}"
        args = [
            self.command,
            "-m",
            "",
            "-On",
            "-Oe",
            "-t",
            str(self.timeout),
            "-r",
            str(self.retries),
            f"-Cr{self.max_repetitions}",
        ]
        if hex_strings:
            args.append("-Ox")
        args += [target, base_oid]
        env = {**os.environ, "SNMPCONFPATH": self._confdir, "MIBS": ""}
        env.pop("SNMP_PERSISTENT_FILE", None)
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                env=env,
                timeout=self.walk_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise SnmpError(f"{self.host}: walking {base_oid} took too long.") from exc
        if proc.returncode != 0 or "Timeout: No Response" in proc.stderr:
            msg = (proc.stderr.strip().splitlines() or ["unknown error"])[-1]
            raise SnmpError(f"{self.host}: {msg}")
        return parse_walk_output(proc.stdout, base_oid)


# ---------------------------------------------------------------------------
# Output parsing
# ---------------------------------------------------------------------------

_LINE_RE = re.compile(r"^(\.?[0-9.]+) = (.*)$")
_NO_VALUE = ("No Such Object", "No Such Instance", "No more variables left")


def parse_walk_output(text: str, base_oid: str) -> list[Row]:
    """Parse `snmpbulkwalk -On` output into (index, value) rows under base_oid."""
    base = tuple(int(x) for x in base_oid.strip(".").split("."))
    rows: list[Row] = []
    current: list | None = None  # [index, type, raw]
    for line in text.splitlines():
        m = _LINE_RE.match(line)
        if m:
            if current:
                rows.append((current[0], _convert(current[1], current[2])))
                current = None
            oid = tuple(int(x) for x in m.group(1).strip(".").split("."))
            rest = m.group(2)
            if any(rest.startswith(s) for s in _NO_VALUE):
                continue
            if oid[: len(base)] != base:
                continue
            typ, _, raw = rest.partition(": ")
            if not _:  # e.g. '""' with no type, or 'NULL'
                typ, raw = rest, ""
            current = [oid[len(base) :], typ.strip(), raw]
        elif current is not None:
            current[2] += "\n" + line  # continuation of a multi-line value
    if current:
        rows.append((current[0], _convert(current[1], current[2])))
    return rows


def _convert(typ: str, raw: str) -> object:
    if typ == "Hex-STRING":
        return bytes.fromhex(raw.replace("\n", " ").strip())
    if typ in ("INTEGER", "Gauge32", "Counter32", "Counter64", "Unsigned32", "UInteger32"):
        m = re.search(r"-?\d+", raw)
        return int(m.group()) if m else raw
    if typ == "Timeticks":
        m = re.search(r"\((\d+)\)", raw)
        return int(m.group(1)) if m else raw
    if typ == "STRING":
        raw = raw.strip()
        if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
            raw = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        return raw
    if typ == "IpAddress":
        return raw.strip()
    return raw.strip()
