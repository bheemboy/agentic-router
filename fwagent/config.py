"""Gateway configuration (set once by the admin, never changed by the AI)."""
from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_CONFIG_PATH = Path(os.environ.get("FWAGENT_CONFIG", "/etc/fwagent/config.yaml"))

_IFNAME = re.compile(r"[A-Za-z0-9_.\-]{1,15}")
_MAC = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
_NAME = re.compile(r"[a-z0-9][a-z0-9\-]{0,40}")
ACCOUNT_NAME = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]*\$?")  # a Linux account name


class ConfigError(ValueError):
    pass


@dataclass
class Device:
    name: str
    mac: str
    ip: str | None = None  # optional DHCP reservation


@dataclass
class Config:
    wan_if: str
    lan_if: str
    lan_address: str  # gateway's LAN address with prefix, e.g. 192.168.10.1/24
    dhcp_range: tuple[str, str] | None
    upstream_dns: list[str]
    admin_tcp_ports: list[int]
    web_port: int
    web_user: str
    web_password_hash: str  # "pbkdf2_sha256$iterations$salt_hex$hash_hex"
    devices: dict[str, Device] = field(default_factory=dict)
    rollback_seconds: int = 60
    log_blocked: bool = True
    state_dir: Path = Path("/var/lib/fwagent")
    nft_path: Path = Path("/etc/fwagent/fwagent.nft")
    dnsmasq_path: Path = Path("/etc/dnsmasq.d/fwagent.conf")
    tls_cert_path: Path = Path("/etc/fwagent/tls/cert.pem")  # the status page's own certificate
    tls_key_path: Path = Path("/etc/fwagent/tls/key.pem")
    allow_quic: bool = False
    chat_can_apply: bool = False  # True lets the chat (MCP) client apply without web/CLI approval
    status_page_can_switch_sets: bool = False  # True lets the status page switch between saved rule sets
    sets_dir: Path = Path("/var/lib/fwagent-sets")
    wan_sources: list[str] | None = None  # who may reach SSH on the WAN port; None = nobody
    wan_status_page: bool = False  # the view-only status page is reachable from the WAN port
    tunnel_account: str | None = None  # the one account allowed to tunnel to LAN devices; None = off
    tunnel_uid: int | None = None  # its user number; filled in by the engine, never read from YAML

    @property
    def lan_ip(self) -> str:
        return str(ipaddress.ip_interface(self.lan_address).ip)

    @property
    def lan_network(self) -> str:
        return str(ipaddress.ip_interface(self.lan_address).network)

    @property
    def wan_sources_plain(self) -> str:
        """Who may reach SSH on the WAN port, in words ("" when nobody may)."""
        if self.wan_sources is None:
            return ""
        if {"0.0.0.0/0", "::/0"} <= set(self.wan_sources):
            return "any address"
        return ", ".join(self.wan_sources)


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ConfigError(msg)


def _seconds(v) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 10 <= v <= 600:
        raise ConfigError(f"rollback_seconds must be a whole number from 10 to 600, not {v!r}")
    return v


def _bool(raw: dict, key: str, default: bool) -> bool:
    """Only a real YAML true/false is accepted, so a quoted "false" can never grant a permission."""
    v = raw.get(key, default)
    if not isinstance(v, bool):
        raise ConfigError(f"{key} must be true or false (without quotes), not {v!r}")
    return v


_ANY_SOURCES = ["0.0.0.0/0", "::/0"]
_SOURCE = re.compile(r"[0-9A-Fa-f:.]+(/\d{1,3})?")


def _wan_sources(value) -> list[str] | None:
    """admin.wan_sources: absent = no admin access from the WAN port; the word any; or a list of
    addresses or ranges. Nothing else is accepted, so a typo can never open the port wider."""
    bad = ConfigError("admin.wan_sources must be the word any or a list of addresses or ranges "
                      f"(for example [198.51.100.0/24]), not {value!r}")
    if value is None:
        return None
    if isinstance(value, str):
        if value == "any":
            return list(_ANY_SOURCES)
        raise bad
    if not isinstance(value, list) or not value:
        raise bad
    out: list[str] = []
    for entry in value:
        if not isinstance(entry, str) or not _SOURCE.fullmatch(entry):
            raise bad
        try:
            net = str(ipaddress.ip_network(entry, strict=True))
        except ValueError:
            raise bad from None
        if net not in out:
            out.append(net)
    return out


def load_config(path: Path | str | None = None) -> Config:
    path = Path(path or DEFAULT_CONFIG_PATH)
    try:
        with open(path) as f:
            raw = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    if not isinstance(raw, dict):
        raise ConfigError(f"{path} must contain settings, not {type(raw).__name__}")
    try:
        return parse_config(raw)
    except ConfigError:
        raise
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise ConfigError(f"{path}: {e}") from e


def parse_config(raw: dict) -> Config:
    net = raw.get("network", {})
    wan_if = net.get("wan_interface", "eth0")
    lan_if = net.get("lan_interface", "eth1")
    _require(bool(_IFNAME.fullmatch(wan_if)), f"bad wan_interface: {wan_if!r}")
    _require(bool(_IFNAME.fullmatch(lan_if)), f"bad lan_interface: {lan_if!r}")
    _require(wan_if != lan_if, "wan_interface and lan_interface must differ")

    lan_address = net.get("lan_address", "192.168.10.1/24")
    try:
        iface = ipaddress.ip_interface(lan_address)
    except ValueError as e:
        raise ConfigError(f"bad lan_address: {e}") from e
    _require(iface.version == 4, "lan_address must be IPv4 (IPv6 LAN support is on the roadmap)")

    dhcp = net.get("dhcp_range")
    dhcp_range = None
    if dhcp:
        start, end = dhcp.get("start"), dhcp.get("end")
        for a in (start, end):
            _require(ipaddress.ip_address(a) in iface.network, f"DHCP address {a} is outside the LAN")
        dhcp_range = (start, end)

    upstream = net.get("upstream_dns", ["1.1.1.1", "9.9.9.9"])
    _require(isinstance(upstream, list) and upstream, "upstream_dns must be a list of IP addresses")
    try:
        upstream = [str(ipaddress.ip_address(str(u))) for u in upstream]
    except ValueError as e:
        raise ConfigError(f"bad upstream_dns entry: {e}") from e

    admin = raw.get("admin", {})
    admin_ports = [int(p) for p in admin.get("tcp_ports", [22])]
    web_port = int(admin.get("web_port", 8080))
    for p in admin_ports + [web_port]:
        _require(0 < p < 65536, f"bad port {p}")
    wan_sources = _wan_sources(admin.get("wan_sources"))
    wan_status_page = _bool(admin, "wan_status_page", False)
    tunnel_account = admin.get("tunnel_account")
    if tunnel_account is not None:
        _require(isinstance(tunnel_account, str) and bool(ACCOUNT_NAME.fullmatch(tunnel_account))
                 and tunnel_account != "root",
                 "admin.tunnel_account must be the name of a Linux account (not root)")
    if wan_sources is not None:
        _require(bool(admin_ports), "admin.tcp_ports must list the SSH port when admin.wan_sources is set")
    if wan_sources is not None or wan_status_page:
        _require(web_port not in admin_ports,
                 f"admin.web_port ({web_port}) must not be one of admin.tcp_ports when admin access "
                 "from the WAN port is switched on")

    devices: dict[str, Device] = {}
    for d in raw.get("devices", []) or []:
        name = str(d["name"]).lower()
        mac = str(d["mac"]).lower()
        _require(bool(_NAME.fullmatch(name)), f"bad device name {name!r} (lowercase letters, digits, dashes)")
        _require(bool(_MAC.fullmatch(mac)), f"bad MAC for {name}: {mac!r}")
        _require(name not in devices, f"duplicate device {name}")
        _require(mac not in {x.mac for x in devices.values()}, f"{name}: MAC {mac} is already used by another device")
        ip = d.get("ip")
        if ip:
            _require(ipaddress.ip_address(ip) in iface.network, f"{name}: reserved IP outside LAN")
        devices[name] = Device(name=name, mac=mac, ip=ip)

    paths = raw.get("paths", {})
    return Config(
        wan_if=wan_if,
        lan_if=lan_if,
        lan_address=lan_address,
        dhcp_range=dhcp_range,
        upstream_dns=upstream,
        admin_tcp_ports=admin_ports,
        web_port=web_port,
        web_user=admin.get("web_user", "admin"),
        web_password_hash=admin.get("web_password_hash", ""),
        devices=devices,
        rollback_seconds=_seconds(raw.get("rollback_seconds", 60)),
        log_blocked=_bool(raw, "log_blocked", True),
        state_dir=Path(paths.get("state_dir", "/var/lib/fwagent")),
        nft_path=Path(paths.get("nft_file", "/etc/fwagent/fwagent.nft")),
        dnsmasq_path=Path(paths.get("dnsmasq_file", "/etc/dnsmasq.d/fwagent.conf")),
        tls_cert_path=Path(paths.get("tls_cert", "/etc/fwagent/tls/cert.pem")),
        tls_key_path=Path(paths.get("tls_key", "/etc/fwagent/tls/key.pem")),
        allow_quic=_bool(raw, "allow_quic", False),
        chat_can_apply=_bool(raw, "chat_can_apply", False),
        status_page_can_switch_sets=_bool(raw, "status_page_can_switch_sets", False),
        sets_dir=Path(paths.get("sets_dir", "/var/lib/fwagent-sets")),
        wan_sources=wan_sources,
        wan_status_page=wan_status_page,
        tunnel_account=tunnel_account,
    )
