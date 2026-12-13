"""Read the TOML config. Secrets are never stored in it, only the names of environment variables."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass

from .snmp import SnmpCredentials

VALID_ROLES = {"switch", "arp"}
SNMP_KEYS = {
    "version",
    "community_env",
    "user",
    "level",
    "auth_protocol",
    "auth_password_env",
    "priv_protocol",
    "priv_password_env",
    "port",
    "timeout",
    "retries",
}


class ConfigError(ValueError):
    pass


@dataclass
class DeviceConfig:
    name: str
    host: str
    roles: list[str]
    port: int
    timeout: float
    retries: int
    credentials: SnmpCredentials


def _env(name: str, what: str, device: str, env: dict) -> str:
    if not name:
        return ""
    value = env.get(name, "")
    if not value:
        raise ConfigError(f"{device}: the {what} is read from the environment variable {name}, which is not set.")
    return value


def load_config(path: str, env: dict | None = None) -> list[DeviceConfig]:
    env = dict(os.environ) if env is None else env
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {path}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path} is not valid TOML: {exc}") from exc

    defaults = data.get("snmp", {})
    unknown = set(defaults) - SNMP_KEYS
    if "community" in defaults or "auth_password" in defaults or "priv_password" in defaults:
        raise ConfigError("Do not put secrets in the config file; use community_env / *_password_env instead.")
    if unknown:
        raise ConfigError(f"Unknown keys in [snmp]: {', '.join(sorted(unknown))}.")

    devices: list[DeviceConfig] = []
    seen: set[str] = set()
    for i, item in enumerate(data.get("device", []), 1):
        name = str(item.get("name", "")).strip()
        host = str(item.get("host", "")).strip()
        if not name or not host:
            raise ConfigError(f"[[device]] #{i} needs a name and a host.")
        if name.lower() in seen:
            raise ConfigError(f"Device name '{name}' appears twice.")
        seen.add(name.lower())
        roles = item.get("roles", ["switch"])
        if not isinstance(roles, list) or not roles or set(roles) - VALID_ROLES:
            raise ConfigError(f"{name}: roles must be a list using {sorted(VALID_ROLES)}.")
        own = item.get("snmp", {})
        if "community" in own or "auth_password" in own or "priv_password" in own:
            raise ConfigError(f"{name}: do not put secrets in the config file; use *_env keys instead.")
        if set(own) - SNMP_KEYS:
            raise ConfigError(f"{name}: unknown keys in [device.snmp]: {', '.join(sorted(set(own) - SNMP_KEYS))}.")
        s = {**defaults, **own}
        version = str(s.get("version", "2c"))
        creds = SnmpCredentials(version=version)
        if version.lower().lstrip("v") in ("1", "2c"):
            creds.community = _env(s.get("community_env", "SNMP_COMMUNITY"), "SNMP community", name, env)
        else:
            creds.user = str(s.get("user", ""))
            creds.level = str(s.get("level", "authPriv"))
            creds.auth_protocol = str(s.get("auth_protocol", "SHA"))
            creds.priv_protocol = str(s.get("priv_protocol", "AES"))
            if creds.level in ("authNoPriv", "authPriv"):
                creds.auth_password = _env(
                    s.get("auth_password_env", "SNMP_AUTH_PASSWORD"), "auth pass phrase", name, env
                )
            if creds.level == "authPriv":
                creds.priv_password = _env(
                    s.get("priv_password_env", "SNMP_PRIV_PASSWORD"), "privacy pass phrase", name, env
                )
        devices.append(
            DeviceConfig(
                name=name,
                host=host,
                roles=list(roles),
                port=int(s.get("port", 161)),
                timeout=float(s.get("timeout", 2)),
                retries=int(s.get("retries", 1)),
                credentials=creds,
            )
        )
    if not devices:
        raise ConfigError("The config has no [[device]] entries.")
    return devices
