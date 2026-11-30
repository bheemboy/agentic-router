"""The policy: a list of allow rules. Everything not allowed is blocked.

The AI never writes firewall rules. It can only propose *changes* to this
policy (add / remove / enable / replace rules), which are validated here and
compiled by deterministic code in compiler.py.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .config import Config
from .services import SERVICES

MAX_RULES = 200
MAX_DOMAINS = 100
MAX_CIDRS = 100

# All patterns are used with fullmatch (a "$" would also accept a trailing newline).
_ID = re.compile(r"[a-z0-9][a-z0-9\-]{0,40}")
_LABEL = r"(?!-)[a-z0-9\-]{1,63}(?<!-)"
_DOMAIN = re.compile(rf"({_LABEL}\.)+[a-z]{{2,63}}")
# Titles are shown on the approval screen, so they can't contain line breaks, arrows, colons
# or anything else that could imitate the description that follows them.
_TITLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .,()/&+'_\-]{0,79}")
PROTOCOLS = ("tcp", "udp", "both")


def clean_text(text, limit: int) -> str:
    """One line of printable text: for summaries and commands shown to the approver."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(text))
    return " ".join(text.split())[:limit]


def _norm_cidr(value) -> str:
    """Parse an address or range and return its canonical text. Rejects anything odd."""
    text = str(value).strip()
    if "%" in text or not re.fullmatch(r"[0-9A-Fa-f:./]{1,49}", text):
        raise PolicyError(f"bad address {text!r}")
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as e:
        raise PolicyError(f"bad address {text!r}") from e
    if net.version == 6 and net.network_address.ipv4_mapped is not None:
        raise PolicyError(f"bad address {text!r}: write IPv4 addresses in IPv4 form")
    return str(net)


class PolicyError(ValueError):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


@dataclass
class Rule:
    id: str
    title: str
    service: str | None = None
    domains: list[str] = field(default_factory=list)
    cidrs: list[str] = field(default_factory=list)
    protocol: str | None = None  # defaults from service, else "tcp"
    ports: list[int] = field(default_factory=list)  # empty + service -> service ports
    devices: list[str] = field(default_factory=list)  # empty = all LAN devices
    enabled: bool = True
    created_at: str = ""
    source: str = ""  # the command that created it

    # ----- derived -----
    def all_domains(self) -> list[str]:
        doms: list[str] = []
        if self.service:
            doms = [d for d, _ in SERVICES[self.service].domains]
        for d in self.domains:
            if d not in doms:
                doms.append(d)
        return doms

    def effective_protocol(self) -> str:
        if self.protocol:
            return self.protocol
        if self.service:
            return SERVICES[self.service].protocol
        return "tcp"

    def effective_ports(self) -> list[int]:
        if self.ports:
            return list(self.ports)
        if self.service:
            return list(SERVICES[self.service].ports)
        return []

    def opens_everything(self) -> bool:
        return any(ipaddress.ip_network(c, strict=False).prefixlen == 0 for c in self.cidrs)

    @staticmethod
    def from_dict(d: dict) -> "Rule":
        """Build a rule from untrusted data. Types are checked strictly; nothing is coerced
        in a way that could change meaning (a text "false" is an error, not True)."""
        if not isinstance(d, dict):
            raise PolicyError("a rule must be an object")
        known = {f for f in Rule.__dataclass_fields__}
        unknown = set(d) - known
        if unknown:
            raise PolicyError(f"unknown rule fields: {sorted(unknown)}")
        for key in ("id", "title"):
            if not isinstance(d.get(key), str):
                raise PolicyError(f"a rule needs a text {key}")
        for key in ("service", "protocol"):
            if d.get(key) is not None and not isinstance(d[key], str):
                raise PolicyError(f"rule {d['id']!r}: {key} must be text")
        for key in ("created_at", "source"):
            if not isinstance(d.get(key, ""), str):
                raise PolicyError(f"rule {d['id']!r}: {key} must be text")
        for key in ("domains", "cidrs", "ports", "devices"):
            if d.get(key) is not None and not isinstance(d[key], list):
                raise PolicyError(f"rule {d['id']!r}: {key} must be a list")
        if type(d.get("enabled", True)) is not bool:
            raise PolicyError(f"rule {d['id']!r}: enabled must be true or false")
        r = Rule(**d)
        r.service = r.service or None
        r.protocol = r.protocol or None
        r.domains = list(dict.fromkeys(str(x).strip().lower().rstrip(".") for x in (r.domains or [])))
        r.cidrs = list(dict.fromkeys(_norm_cidr(x) for x in (r.cidrs or [])))
        ports = []
        for p_ in (r.ports or []):
            if type(p_) is not int:
                raise PolicyError(f"rule {r.id!r}: ports must be whole numbers")
            ports.append(p_)
        r.ports = sorted(set(ports))
        r.devices = list(dict.fromkeys(str(x).strip().lower() for x in (r.devices or [])))
        return r


@dataclass(frozen=True)
class ForwardTarget:
    ip: str
    destination_port: int

    def __str__(self):
        return f"{self.ip}:{self.destination_port}"


@dataclass
class Policy:
    rules: list[Rule] = field(default_factory=list)

    reservations: dict[str, dict] = field(default_factory=dict)  # MAC -> hostname and IP
    dns_records: dict[str, str] = field(default_factory=dict)  # hostname -> IPv4

    port_forwards: dict[tuple[str, int], ForwardTarget] = field(default_factory=dict)

    @property
    def rdp_forwards(self):
        """Compatibility view for older status clients."""
        return {port: target.ip for (proto, port), target in self.port_forwards.items()
                if proto == "tcp" and target.destination_port == 3389}

    def forwarding_records(self):
        return [{"protocol": proto, "wan_port": port, **asdict(target)}
                for (proto, port), target in sorted(self.port_forwards.items())]

    def get(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.id == rule_id), None)

    def to_dict(self) -> dict:
        data = {"version": 1, "rules": [asdict(r) for r in self.rules]}
        if self.reservations:
            data["reservations"] = copy.deepcopy(self.reservations)
        if self.dns_records:
            data["dns_records"] = dict(self.dns_records)
        if self.port_forwards:
            data["port_forwards"] = self.forwarding_records()
        return data

    @staticmethod
    def from_dict(d: dict) -> "Policy":
        result = Policy(rules=[Rule.from_dict(r) for r in d.get("rules", [])])
        for mac, record in d.get("reservations", {}).items():
            _apply_lan(result, {"op": "set_reservation", "mac": mac, **record})
        for name, ip in d.get("dns_records", {}).items():
            _apply_lan(result, {"op": "set_dns", "hostname": name, "ip": ip})
        for record in d.get("rdp_forwards", []):
            _apply_forward(result, {**record, "op": "set_rdp_forward"})
        for record in d.get("port_forwards", []):
            _apply_forward(result, {**record, "op": "set_port_forward"})
        return result


# ---------------------------------------------------------------- validation

def validate_rule(rule: Rule, config: Config) -> list[str]:
    """Raise PolicyError on invalid rules; return human warnings."""
    warnings: list[str] = []
    if not _ID.fullmatch(rule.id):
        raise PolicyError(f"rule id {rule.id!r}: use lowercase letters, digits and dashes")
    if not _TITLE.fullmatch(rule.title):
        raise PolicyError(f"rule {rule.id}: the title must be 1-80 plain characters "
                          "(letters, digits, spaces and . , ( ) / & + ' _ -)")
    if rule.service and rule.service not in SERVICES:
        raise PolicyError(f"rule {rule.id}: unknown service {rule.service!r}; known: {', '.join(SERVICES)}")
    if rule.protocol and rule.protocol not in PROTOCOLS:
        raise PolicyError(f"rule {rule.id}: protocol must be one of {PROTOCOLS}")
    if len(rule.domains) > MAX_DOMAINS or len(rule.cidrs) > MAX_CIDRS:
        raise PolicyError(f"rule {rule.id}: too many domains or addresses")
    for d in rule.domains:
        if not _DOMAIN.fullmatch(d) or len(d) > 253:
            raise PolicyError(f"rule {rule.id}: {d!r} is not a valid domain name (no wildcards or URLs; subdomains are included automatically)")
    lan = ipaddress.ip_network(config.lan_network)
    for c in rule.cidrs:
        net = ipaddress.ip_network(_norm_cidr(c))
        if net.version == 4 and net.overlaps(lan) and net.prefixlen > 0:
            raise PolicyError(f"rule {rule.id}: {c} is inside your LAN; rules only control traffic to the internet")
    for p in rule.ports:
        if not 0 < p < 65536:
            raise PolicyError(f"rule {rule.id}: bad port {p}")
    for dev in rule.devices:
        if dev not in config.devices:
            known = ", ".join(config.devices) or "(none defined in config.yaml)"
            raise PolicyError(f"rule {rule.id}: unknown device {dev!r}; known devices: {known}")
    if not (rule.all_domains() or rule.cidrs or rule.effective_ports()):
        raise PolicyError(f"rule {rule.id}: needs a service, domains, addresses or ports")
    if rule.all_domains() and rule.cidrs:
        raise PolicyError(f"rule {rule.id}: use either domains or IP addresses in one rule, not both")
    if rule.opens_everything():
        who = ", ".join(rule.devices) or "ALL devices"
        warnings.append(f"Rule '{rule.title}' allows {who} to reach any internet address.")
    if not (rule.all_domains() or rule.cidrs):
        warnings.append(f"Rule '{rule.title}' allows ports {rule.effective_ports()} to ANY internet address.")
    if rule.effective_protocol() in ("udp", "both") and 443 in rule.effective_ports():
        warnings.append(f"Rule '{rule.title}' allows QUIC (UDP 443).")
    elif config.allow_quic and rule.enabled and 443 in rule.effective_ports():
        warnings.append(f"Rule '{rule.title}' will also allow UDP port 443 (QUIC), because allow_quic "
                        "is switched on in config.yaml.")
    return warnings


def validate_policy(policy: Policy, config: Config) -> list[str]:
    if len(policy.rules) > MAX_RULES:
        raise PolicyError(f"too many rules (max {MAX_RULES})")
    _validate_lan(policy, config)
    network = ipaddress.ip_network(config.lan_network)
    if len(policy.port_forwards) > MAX_RULES:
        raise PolicyError(f"too many port forwards (max {MAX_RULES})")
    for (proto, port), target in policy.port_forwards.items():
        if proto == "tcp" and (port in config.admin_tcp_ports or port == config.web_port):
            raise PolicyError(f"WAN port {port} is reserved for gateway management")
        if proto == "udp" and port == 68:
            raise PolicyError("UDP 68 is reserved for WAN DHCP")
        ip = ipaddress.IPv4Address(target.ip)
        if ip not in network or ip in (network.network_address, network.broadcast_address) or target.ip == config.lan_ip:
            raise PolicyError(f"{target} is not a LAN server address")
    ids = [r.id for r in policy.rules]
    dup = {i for i in ids if ids.count(i) > 1}
    if dup:
        raise PolicyError(f"duplicate rule ids: {sorted(dup)}")
    warnings: list[str] = []
    for r in policy.rules:
        warnings += validate_rule(r, config)
    return warnings


# ---------------------------------------------------------------- changes

LAN_OPS = ("set_reservation", "remove_reservation", "set_dns", "remove_dns")
FORWARD_OPS = ("set_port_forward", "remove_port_forward")
LEGACY_FORWARD_OPS = ("set_rdp_forward", "remove_rdp_forward")
OPS = ("add_rule", "remove_rule", "set_enabled", "replace_all", *LAN_OPS, *FORWARD_OPS)


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise PolicyError("port must be an integer from 1 to 65535")
    return value


def _apply_forward(policy, op):
    legacy = op["op"] in LEGACY_FORWARD_OPS
    add = op["op"].startswith("set_")
    fields = {"op", "wan_port"}
    if add:
        fields.add("ip")
    if not legacy:
        fields.add("protocol")
        if add:
            fields.add("destination_port")
    if set(op) != fields:
        raise PolicyError(f"{op['op']} requires exactly {', '.join(sorted(fields))}")
    proto = "tcp" if legacy else op["protocol"]
    if proto not in ("tcp", "udp"):
        raise PolicyError("choose tcp or udp for the forward")
    key = (proto, _port(op["wan_port"]))
    current = policy.port_forwards.get(key)
    if legacy and current and current.destination_port != 3389:
        raise PolicyError("use the generic forwarding operation for this mapping")
    if add:
        try:
            if not isinstance(op["ip"], str):
                raise ValueError
            ip = str(ipaddress.IPv4Address(op["ip"]))
        except ValueError as exc:
            raise PolicyError("port forwarding requires a LAN IPv4 address") from exc
        policy.port_forwards[key] = ForwardTarget(ip, 3389 if legacy else _port(op["destination_port"]))
    elif policy.port_forwards.pop(key, None) is None:
        raise PolicyError(f"no forward on WAN {proto.upper()} {key[1]}")


def forward_changes(before, after):
    for key in sorted(before.port_forwards.keys() | after.port_forwards.keys()):
        old, new = before.port_forwards.get(key), after.port_forwards.get(key)
        if old != new:
            yield key, old, new


def restore_forward_ops(before, after, current):
    ops = []
    for (proto, port), old, _ in forward_changes(before, after):
        if current.port_forwards.get((proto, port)) == old:
            continue
        if old is None:
            ops.append({"op": "remove_port_forward", "protocol": proto, "wan_port": port})
        else:
            ops.append({"op": "set_port_forward", "protocol": proto, "wan_port": port, **asdict(old)})
    return ops


def _apply_lan(policy, op):
    kind = op["op"]
    reservation = kind.endswith("reservation")
    adding = kind.startswith("set_")
    key_field = "mac" if reservation else "hostname"
    fields = {"op", key_field}
    if adding:
        fields.update(("ip", "hostname"))
    if set(op) != fields or not all(isinstance(op[k], str) for k in fields):
        raise PolicyError(f"{kind} expects exactly {', '.join(sorted(fields))} as text")
    name = op.get("hostname", "").lower().removesuffix(".")
    if "hostname" in op:
        if not re.fullmatch(_LABEL, name) and (reservation or not re.fullmatch(rf"(?:{_LABEL}\.)+home\.arpa", name)):
            raise PolicyError("use a local hostname, or a name under home.arpa for a DNS record")
        if len(name) > 253 or name.isdigit() or name in ("localhost", "localhost.localdomain"):
            raise PolicyError("invalid local hostname")
    if reservation:
        key = op["mac"].lower()
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", key) or int(key[:2], 16) & 1 or key == "00:00:00:00:00:00":
            raise PolicyError("use a unicast device MAC address")
        records = policy.reservations
    else:
        key, records = name, policy.dns_records
    if adding:
        try:
            ip = str(ipaddress.IPv4Address(op["ip"]))
        except ValueError as exc:
            raise PolicyError("use a LAN IPv4 address") from exc
        records[key] = {"hostname": name, "ip": ip} if reservation else ip
    elif key in records:
        del records[key]
    else:
        raise PolicyError(f"no chat-managed entry for {key}")


def _validate_lan(policy, config):
    if not (policy.reservations or policy.dns_records):
        return
    if len(policy.reservations) + len(policy.dns_records) > 1024:
        raise PolicyError("too many LAN records")
    network = ipaddress.ip_network(config.lan_network)
    admin = list(config.devices.values())
    ips = {d.ip for d in admin if d.ip}
    macs = {d.mac for d in admin}
    names = {d.name: d.ip for d in admin}
    if policy.reservations and not config.dhcp_range:
        raise PolicyError("DHCP is disabled on this LAN")
    for mac, record in policy.reservations.items():
        name, ip = record["hostname"], record["ip"]
        if ip in ips or mac in macs or name in names:
            raise PolicyError(f"reservation conflicts with an existing device: {mac} {name} {ip}")
        ips.add(ip)
        names[name] = ip
    for name, ip in policy.dns_records.items():
        if name in names and names[name] != ip:
            raise PolicyError(f"DNS and DHCP disagree on the IP for {name}")
    for ip in {r["ip"] for r in policy.reservations.values()} | set(policy.dns_records.values()):
        addr = ipaddress.IPv4Address(ip)
        if addr not in network or addr in (network.network_address, network.broadcast_address) or ip == config.lan_ip:
            raise PolicyError(f"{ip} is not a usable LAN client address")


def lan_changes(before, after):
    for kind, old, new in (("reservation", before.reservations, after.reservations),
                           ("dns", before.dns_records, after.dns_records)):
        for key in sorted(old.keys() | new.keys()):
            if old.get(key) != new.get(key):
                yield kind, key, old.get(key), new.get(key)


def restore_lan_ops(before, after, current):
    ops = []
    for kind, key, original, changed in lan_changes(before, after):
        field_name = "mac" if kind == "reservation" else "hostname"
        entries = current.reservations if kind == "reservation" else current.dns_records
        if original == entries.get(key):
            continue
        if original is None:
            ops.append({"op": "remove_" + kind, field_name: key})
        else:
            data = original if kind == "reservation" else {"ip": original}
            ops.append({"op": "set_" + kind, field_name: key, **data})
    return ops


ENGINE_FIELDS = ("created_at", "source")  # set by the engine, never taken from a proposal


def _rule_from_op(rd: dict) -> Rule:
    if not isinstance(rd, dict):
        raise PolicyError("a rule must be an object")
    return Rule.from_dict({k: v for k, v in rd.items() if k not in ENGINE_FIELDS})


def apply_ops(policy: Policy, ops: list[dict], source: str = "") -> Policy:
    """Pure function: return a new policy with ops applied.
    created_at/source in proposed rules are ignored; the engine sets them."""
    new = copy.deepcopy(policy)
    for op in ops:
        if not isinstance(op, dict):
            raise PolicyError("each operation must be an object")
        kind = op.get("op")
        if kind in FORWARD_OPS or kind in LEGACY_FORWARD_OPS:
            _apply_forward(new, op)
        elif kind in LAN_OPS:
            _apply_lan(new, op)
        elif kind == "add_rule":
            rule = _rule_from_op(op["rule"])
            rule.created_at = now_iso()
            rule.source = source
            if new.get(rule.id):
                raise PolicyError(f"a rule with id {rule.id!r} already exists")
            new.rules.append(rule)
        elif kind == "remove_rule":
            if not new.get(op["id"]):
                raise PolicyError(f"no rule with id {op['id']!r}")
            new.rules = [r for r in new.rules if r.id != op["id"]]
        elif kind == "set_enabled":
            r = new.get(op["id"])
            if not r:
                raise PolicyError(f"no rule with id {op['id']!r}")
            if type(op.get("enabled")) is not bool:
                raise PolicyError("set_enabled needs enabled: true or false")
            r.enabled = op["enabled"]
        elif kind == "replace_all":
            rules = []
            for rd in op.get("rules", []):
                rule = _rule_from_op(rd)
                old = policy.get(rule.id)
                rule.created_at = old.created_at if old else now_iso()
                rule.source = old.source if old else source
                rules.append(rule)
            new.rules = rules
        else:
            raise PolicyError(f"unknown operation {kind!r}; allowed: {OPS}")
    return new


def inverse_ops(before: Policy, after: Policy) -> list[dict]:
    """Ops that turn `after` back into `before` for the rules this change touched."""
    ops: list[dict] = []
    b = {r.id: r for r in before.rules}
    a = {r.id: r for r in after.rules}
    for rid in a:
        if rid not in b:
            ops.append({"op": "remove_rule", "id": rid})
    for rid, r in b.items():
        if rid not in a:
            ops.append({"op": "add_rule", "rule": asdict(r)})
        elif asdict(a[rid]) != asdict(r):
            ops.append({"op": "remove_rule", "id": rid})
            ops.append({"op": "add_rule", "rule": asdict(r)})
    return ops + restore_lan_ops(before, after, after) + restore_forward_ops(before, after, after)


# ---------------------------------------------------------------- plain English

def _cidr_text(c: str) -> str:
    net = ipaddress.ip_network(c, strict=False)
    if net.prefixlen == 0:
        return "any IPv4 address" if net.version == 4 else "any IPv6 address"
    return c


def describe_rule(rule: Rule, full: bool = False) -> str:
    """One-line description. full=True lists every destination (used wherever a person approves)."""
    who = ", ".join(rule.devices) if rule.devices else "all devices"
    proto = {"tcp": "TCP", "udp": "UDP", "both": "TCP/UDP"}[rule.effective_protocol()]
    ports = rule.effective_ports()
    port_txt = f"{proto} port{'s' if len(ports) > 1 else ''} {', '.join(map(str, ports))}" if ports else f"any {proto} port"
    if rule.all_domains():
        doms = rule.all_domains()
        if full or len(doms) <= 3:
            dest = ", ".join(doms)
        else:
            dest = ", ".join(doms[:3]) + f" and {len(doms) - 3} more"
    elif rule.cidrs:
        dest = ", ".join(_cidr_text(c) for c in rule.cidrs)
    else:
        dest = "any address"
    state = "" if rule.enabled else " (paused)"
    return f"{rule.title}: {who} → {dest} on {port_txt}{state}"


def _rule_changes(old: Rule, new: Rule) -> list[str]:
    """Every effective difference between two versions of a rule, item by item."""
    out: list[str] = []
    for label, a, b in (
        ("destination", old.all_domains() + [_cidr_text(c) for c in old.cidrs], new.all_domains() + [_cidr_text(c) for c in new.cidrs]),
        ("port", [str(p) for p in old.effective_ports()] or ["any"], [str(p) for p in new.effective_ports()] or ["any"]),
        ("device", old.devices or ["all devices"], new.devices or ["all devices"]),
    ):
        out += [f"    + {label} {x}" for x in b if x not in a]
        out += [f"    - {label} {x}" for x in a if x not in b]
    if old.effective_protocol() != new.effective_protocol():
        out.append(f"    protocol {old.effective_protocol()} -> {new.effective_protocol()}")
    if old.title != new.title:
        out.append(f"    renamed '{old.title}' -> '{new.title}'")
    if old.enabled != new.enabled:
        out.append("    resumed" if new.enabled else "    paused")
    return out


def describe_diff(before: Policy, after: Policy) -> list[str]:
    out: list[str] = []
    b = {r.id: r for r in before.rules}
    a = {r.id: r for r in after.rules}
    for rid, r in a.items():
        if rid not in b:
            out.append(f"ADD    {describe_rule(r, full=True)}")
        elif asdict(r) != asdict(b[rid]):
            if r.enabled != b[rid].enabled and {**asdict(r), "enabled": None} == {**asdict(b[rid]), "enabled": None}:
                out.append(f"{'RESUME' if r.enabled else 'PAUSE '} {r.title}")
            else:
                out.append("\n".join([f"CHANGE {describe_rule(r, full=True)}"] + _rule_changes(b[rid], r)))
    for rid, r in b.items():
        if rid not in a:
            out.append(f"REMOVE {describe_rule(r, full=True)}")
    for kind, key, old, new in lan_changes(before, after):
        label = "DHCP reservation" if kind == "reservation" else "local DNS record"
        def describe(value):
            if value is None:
                return "absent"
            return f"{value['hostname']} at {value['ip']}" if kind == "reservation" else value
        out.append(f"{label} {key}: {describe(old)} → {describe(new)}")
    for (proto, port), old, new in forward_changes(before, after):
        source = f"Forward from any WAN source on {proto.upper()} {port}"
        out.append(f"{source}: {old or 'absent'} → {new or 'absent'}")
    return out or ["(no change)"]


# ---------------------------------------------------------------- storage

def atomic_write(path: Path, text: str) -> None:
    """Write a file so that a crash leaves either the old or the new version, never half of one.
    The temporary name starts with a dot: dnsmasq ignores such files in its config folder."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.tmp{os.getpid()}")
    with open(tmp, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    fsync_dir(path.parent)


def fsync_dir(directory: Path) -> None:
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class Store:
    """policy.json + history.jsonl + pending proposals under state_dir."""

    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "proposals").mkdir(exist_ok=True)
        (self.dir / "backups").mkdir(exist_ok=True)

    @property
    def policy_path(self) -> Path:
        return self.dir / "policy.json"

    def load_policy(self) -> Policy:
        if not self.policy_path.exists():
            return Policy()
        try:
            return Policy.from_dict(json.loads(self.policy_path.read_text()))
        except json.JSONDecodeError as e:
            raise PolicyError(f"{self.policy_path} is damaged ({e}); restore it from "
                              f"{self.dir / 'backups'}") from e

    def save_policy(self, policy: Policy) -> None:
        atomic_write(self.policy_path, json.dumps(policy.to_dict(), indent=2))

    # proposals
    def save_proposal(self, prop: dict) -> None:
        atomic_write(self.dir / "proposals" / f"{prop['id']}.json", json.dumps(prop, indent=2))

    def load_proposal(self, pid: str) -> dict:
        if not isinstance(pid, str) or not re.fullmatch(r"[a-f0-9]{8,32}", pid):
            raise PolicyError("bad proposal id")
        p = self.dir / "proposals" / f"{pid}.json"
        if not p.exists():
            raise PolicyError(f"no proposal {pid}")
        try:
            return json.loads(p.read_text())
        except json.JSONDecodeError as e:
            raise PolicyError(f"proposal {pid} is damaged; propose the change again") from e

    def list_proposals(self) -> list[dict]:
        out = []
        for p in (self.dir / "proposals").glob("*.json"):
            try:
                out.append(json.loads(p.read_text()))
            except (OSError, json.JSONDecodeError):
                continue
        return out

    # history
    def append_history(self, entry: dict) -> None:
        path = self.dir / "history.jsonl"
        # If the last write was cut short (power loss), the file ends mid-line. Finish that line
        # first, or the new record would be glued to the damaged one and become unreadable.
        needs_newline = False
        try:
            with open(path, "rb") as f:
                f.seek(0, 2)
                if f.tell() > 0:
                    f.seek(-1, 2)
                    needs_newline = f.read(1) != b"\n"
        except FileNotFoundError:
            pass
        with open(path, "a") as f:
            f.write(("\n" if needs_newline else "") + json.dumps(entry) + "\n")
            f.flush()
            os.fsync(f.fileno())
        fsync_dir(self.dir)

    def history(self) -> list[dict]:
        """A line that can't be read (e.g. cut short by a power loss) is skipped, never fatal."""
        p = self.dir / "history.jsonl"
        if not p.exists():
            return []
        out = []
        for line in p.read_text(errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(e, dict) and "id" in e and "status" in e:
                out.append(e)
        return out

    def update_history(self, change_id: str, **fields) -> None:
        entries = self.history()
        for e in entries:
            if e["id"] == change_id:
                e.update(fields)
        atomic_write(self.dir / "history.jsonl", "".join(json.dumps(e) + "\n" for e in entries))

    def prune(self, keep_days: int = 30, keep_ids: tuple[str, ...] = ()) -> int:
        """Delete old finished proposals and old backups. Returns how many were removed."""
        import shutil
        cutoff = time.time() - keep_days * 86400
        removed = 0
        open_ids = {e["id"] for e in self.history() if e.get("status") in ("applying", "pending_confirm", "needs_repair")}
        for p in (self.dir / "proposals").glob("*.json"):
            if p.stem not in open_ids and p.stat().st_mtime < cutoff:
                p.unlink(missing_ok=True)
                removed += 1
        for b in (self.dir / "backups").iterdir():
            if b.name in open_ids or b.name in keep_ids or b.name == "init":
                continue
            if b.stat().st_mtime < cutoff:
                shutil.rmtree(b, ignore_errors=True)
                removed += 1
        return removed


def new_id() -> str:
    return uuid.uuid4().hex[:12]
