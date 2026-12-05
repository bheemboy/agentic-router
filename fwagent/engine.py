"""Propose -> approve -> apply (with auto-rollback) -> confirm, plus undo, recovery and status.

Safety rules this module enforces:
- Both generated configs are checked (nft -c, dnsmasq --test) BEFORE anything live changes.
  They are staged outside dnsmasq's config folder and always cleaned up.
- Every state-changing operation runs under one cross-process lock (flock on state_dir/.lock).
- A change is recorded as "applying" (fsynced) before the live change starts. If any live step
  fails, the previous files, policy and live rules are restored and the change is marked "failed".
- An unconfirmed change is undone by the watchdog, by recover_expired() if the watchdog died,
  or by boot_recover() if the gateway restarted during the confirmation window.
- Routing (ip_forward) is switched on only after the rules are loaded, and off when they are removed,
  so a gateway without rules does not route.
- config.yaml is re-read before every live change, so a long-running process never re-applies old settings.
"""
from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import itertools
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import time
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .compiler import (
    TABLE, compile_dnsmasq, compile_nft, dnsmasq_problems, domain_set_base, domain_set_names,
)
from .config import ACCOUNT_NAME, Config, ConfigError, load_config
from . import rulesets
from .policy import (
    ENGINE_FIELDS, Policy, PolicyError, Store, _rule_from_op, apply_ops, atomic_write, clean_text, describe_diff, describe_rule,
    fsync_dir, lan_changes, new_id, now_iso, forward_changes, restore_lan_ops, restore_forward_ops, validate_policy,
)

PROPOSAL_TTL = timedelta(hours=24)
OPEN_STATES = ("applying", "pending_confirm")
# A rollback or restore whose live step failed: files and policy are back to the previous
# version, but the running firewall/DNS may not match. Blocks new changes until `fw-agent repair`.
NEEDS_REPAIR = "needs_repair"
# State file: where the rules file and dnsmasq file of the switched-on firewall live.
ACTIVE_PATHS = "active-paths.json"
RESET_PENDING = "reset-pending"  # a `fw-agent reset` that has started deleting and not finished
# Everything this program keeps in its records folder. A reset refuses a folder holding anything else.
RECORDS = (".lock", "policy.json", "history.jsonl", "learned.json", ACTIVE_PATHS, "init-pending",
           "init-confirmed", "off-pending", RESET_PENDING, "proposals", "backups")
REFRESH_WINDOW = timedelta(hours=2)  # the hourly refresh keeps addresses answered this recently
SBIN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DNSMASQ_SKIP = ".dpkg-dist,.dpkg-old,.dpkg-new"  # same exclusions as Debian's dnsmasq service


def _comparable(rule_dict: dict | None) -> dict | None:
    if rule_dict is None:
        return None
    return {k: v for k, v in rule_dict.items() if k not in ("created_at", "source")}


class EngineError(RuntimeError):
    pass


class UndoConflict(EngineError):
    """Undo would overwrite a later change to the same rules."""


class System:
    """Runs system commands. dry_run=True records commands instead of running mutating ones."""

    # A real machine: the status page ties each listener to its network port and serves HTTPS
    # with its own certificate. The test doubles do neither.
    ties_ports = True

    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.log: list[list[str]] = []

    def run(self, cmd: list[str], check: bool = True, input: str | None = None, mutating: bool = True) -> str:
        self.log.append(cmd)
        if self.dry_run and mutating:
            return ""
        env = dict(os.environ)
        env["PATH"] = SBIN_PATH + ":" + env.get("PATH", "")  # nft, sysctl etc. live in /usr/sbin
        try:
            res = subprocess.run(cmd, input=input, capture_output=True, text=True, timeout=60, env=env)
        except FileNotFoundError:
            if check:
                raise EngineError(f"command not found: {cmd[0]}")
            return ""
        except subprocess.TimeoutExpired:
            if check:
                raise EngineError(f"{' '.join(cmd)} did not finish within 60 seconds")
            return ""
        if check and res.returncode != 0:
            raise EngineError(f"{' '.join(cmd)} failed: {res.stderr.strip() or res.stdout.strip()}")
        return res.stdout


    def has(self, command: str) -> bool:
        import shutil
        return shutil.which(command, path=SBIN_PATH + ":" + os.environ.get("PATH", "")) is not None

    def accounts_on_machine(self) -> list[tuple[str, int]]:
        """Every account in the system's user list, as (name, user number). Read-only."""
        import pwd
        try:
            return [(p.pw_name, p.pw_uid) for p in pwd.getpwall()]
        except (OSError, KeyError) as e:
            raise EngineError(f"could not read the account list: {e}")

    def account_info(self, name: str) -> tuple[int, list[str]] | None:
        """An account's user number and the names of its groups (primary and others), or None
        when there is no such account. Read-only."""
        import grp
        import pwd
        try:
            p = pwd.getpwnam(name)
        except KeyError:
            return None
        except OSError as e:
            raise EngineError(f"could not look up the account {name}: {e}")
        try:
            gids = os.getgrouplist(name, p.pw_gid)
        except OSError as e:
            raise EngineError(f"could not list the groups of the account {name}: {e}")
        groups = []
        for gid in gids:
            try:
                groups.append(grp.getgrgid(gid).gr_name)
            except KeyError:
                groups.append(str(gid))  # a group with no name: its number stands in
            except OSError as e:
                raise EngineError(f"could not list the groups of the account {name}: {e}")
        return p.pw_uid, sorted(set(groups))


# Accounts the SSH check asks about besides root: people's accounts (Debian's UID_MIN and up,
# except nobody). A name `sshd -T -C user=...` can't carry safely is "could not check".
PERSON_UID_MIN, NOBODY_UID = 1000, 65534


def _policy_hash(policy: Policy) -> str:
    return hashlib.sha256(json.dumps(policy.to_dict(), sort_keys=True).encode()).hexdigest()[:16]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(iso: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(iso) if iso else None
    except (ValueError, TypeError):
        return None


def _narrows(before: Policy, after: Policy) -> bool:
    """True if the change removes, pauses or alters any rule that was active before
    (so connections opened under it must be cut). Pure additions return False."""
    for r in before.rules:
        if not r.enabled:
            continue
        new = after.get(r.id)
        if new is None or not new.enabled or _comparable(asdict(new)) != _comparable(asdict(r)):
            return True
    return False


def _delete(entry: Path) -> None:
    """Delete a file, a link (never what it points at) or a whole folder."""
    if entry.is_dir() and not entry.is_symlink():
        shutil.rmtree(entry)
    else:
        entry.unlink(missing_ok=True)


class Engine:
    dns_log = Path("/var/log/fwagent-dns.log")

    def __init__(self, config: Config, store: Store | None = None, system: System | None = None,
                 config_path: Path | None = None):
        self.config = config
        self.config_path = config_path
        self.store = store or Store(config.state_dir)
        self.sys = system or System()
        self.notes: list[str] = []  # things worth telling the user (e.g. checks skipped in a dry run)
        self.config = self._with_tunnel_uid(config)
        # True for the rollback timer: it is bound to the store that recorded the change,
        # whatever config.yaml says about state_dir by the time it fires.
        self._state_dir_override = False

    # ------------------------------------------------------------ locking
    @contextmanager
    def _lock(self):
        lock_path = self.store.dir / ".lock"
        with open(lock_path, "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    # ------------------------------------------------------------ config and preflight
    def _reload_config(self) -> None:
        """Re-read config.yaml before a live change, so a long-running process (status page,
        chat server) never re-applies the settings it happened to start with."""
        if self.sys.dry_run or not self.config_path:
            return  # a dry run, or an engine built from settings in memory (no file behind it)
        # A config file that has gone missing is a problem like any other unreadable file:
        # load_config raises, and nothing is done with the settings this process remembers.
        try:
            new = load_config(self.config_path)
        except ConfigError as e:
            raise EngineError(f"config.yaml has a problem, so nothing was changed: {e}") from e
        if not self._state_dir_override and Path(new.state_dir).resolve() != self.store.dir.resolve():
            # This process holds its lock and records in the old folder; a change recorded there
            # would be invisible to anything started with the new setting (e.g. the rollback timer).
            raise EngineError(
                f"paths.state_dir in config.yaml changed from {self.store.dir} to {new.state_dir} while this "
                "service was running. Nothing was changed. Restart the Agentic Router services "
                "(systemctl restart fwagent-web) and reconnect chat before making changes.")
        new.state_dir = self.store.dir
        new = self._with_tunnel_uid(new)
        self.config = new

    def _with_tunnel_uid(self, cfg: Config) -> Config:
        """`cfg` with the user number of the account for SSH tunnels filled in, looked up on this
        machine now (never read from config.yaml). None when tunnels are off, or when there is no
        such account or its number is one the rules must never name (below PERSON_UID_MIN, or
        nobody's): a rule for number 0 would cut off root's own connections. `_preflight` then
        refuses, saying why."""
        name = cfg.tunnel_account
        if name is None:
            return cfg if cfg.tunnel_uid is None else replace(cfg, tunnel_uid=None)
        try:
            info = self.sys.account_info(name)
        except EngineError:
            info = None  # on purpose: `_preflight` refuses and status warns, saying it could not be looked up
        uid = info[0] if info is not None and info[0] >= PERSON_UID_MIN and info[0] != NOBODY_UID else None
        if self.sys.dry_run and info is None:
            self.notes.append(f"The account {name} for SSH tunnels is not on this machine, so its rules are not shown.")
        elif self.sys.dry_run and uid is None:
            self.notes.append(f"The account {name} for SSH tunnels has user number {info[0]}, which can't be used "
                              f"(it needs {PERSON_UID_MIN} or more, and not {NOBODY_UID}), so its rules are not shown.")
        return replace(cfg, tunnel_uid=uid)

    def _require_chat_permission(self) -> None:
        """Chat may apply or confirm only while config.yaml says so right now. Called under the
        lock, so turning chat_can_apply off takes effect at once, even for a running chat session."""
        self._reload_config()
        if not self.config.chat_can_apply:
            raise EngineError("chat is not allowed to apply or confirm changes (chat_can_apply is off in "
                              "config.yaml). A person can approve it on the gateway with `fw-agent approve <id>`.")

    def _link_exists(self, name: str) -> bool:
        raw = self.sys.run(["ip", "-j", "link", "show", "dev", name], check=False, mutating=False)
        try:
            return bool(json.loads(raw or "[]"))
        except json.JSONDecodeError:
            return False

    def _preflight(self, need_lan_address: bool) -> None:
        """Refuse to load rules that name network ports this machine doesn't have:
        rules for a mistyped LAN port would lock everyone out."""
        if self.sys.dry_run:
            return
        cfg = self.config
        missing = [c for c in ("nft", "dnsmasq", "conntrack", "sysctl", "ip", "ss") if not self.sys.has(c)]
        if missing:
            raise EngineError(f"missing program(s): {', '.join(missing)}. Run install.sh again "
                              "(or: apt-get install nftables dnsmasq conntrack iproute2). Nothing was changed.")
        for role, name in (("wan_interface", cfg.wan_if), ("lan_interface", cfg.lan_if)):
            if not self._link_exists(name):
                raise EngineError(f"{role} is set to {name!r} in config.yaml, but this machine has no such "
                                  "network port (see `ip link`). Nothing was changed.")
        if need_lan_address:
            have = [a.split("/")[0] for a in self._iface(cfg.lan_if)["addresses"]]
            if cfg.lan_ip not in have:
                raise EngineError(
                    f"the LAN port {cfg.lan_if} does not have the address {cfg.lan_ip} "
                    f"(it has: {', '.join(have) or 'none'}). Set it up first (README, 'Network setup'), "
                    "or check that wan_interface and lan_interface aren't swapped. Nothing was changed.")
        if cfg.wan_status_page:
            why = self._web_port_problem()
            if why:
                raise EngineError(f"admin.wan_status_page opens admin.web_port {cfg.web_port} on the WAN port "
                                  f"{cfg.wan_if}, but {why}. Nothing was changed.")
        if cfg.wan_sources is not None:
            why = self._wan_ssh_password_problem(live=True)
            if why:
                raise EngineError(
                    f"admin.wan_sources lets SSH in from the WAN port {cfg.wan_if}, which is only safe when the "
                    f"SSH server accepts nothing but keys there. But {why}. Nothing was changed.\n"
                    "Put these lines in /etc/ssh/sshd_config.d/50-fwagent.conf (make sure your SSH key "
                    "works first), then run: systemctl reload ssh\n"
                    "    PasswordAuthentication no\n"
                    "    KbdInteractiveAuthentication no\n"
                    "and remove any Match block that turns passwords back on for an account or group.\n"
                    "Once the firewall is on, you can let people on the LAN side log in with a password "
                    "again by adding these two lines below them and reloading once more:\n"
                    f"    Match LocalAddress {cfg.lan_ip}\n"
                    "        PasswordAuthentication yes")
        if cfg.tunnel_account is not None:
            settings = self._admin_settings()
            why = self._tunnel_account_problem(settings)
            if why:
                raise EngineError(
                    f"admin.tunnel_account names an account the firewall can't safely use for SSH tunnels: {why}. "
                    "Fix that, or remove admin.tunnel_account from config.yaml and run fw-agent init. "
                    "Nothing was changed.")
            why = self._tunnel_ssh_problem(settings)
            if why:
                name = cfg.tunnel_account
                raise EngineError(
                    f"admin.tunnel_account lets the account {name} open SSH tunnels to the LAN, which is only safe "
                    f"when the SSH server lets it do nothing else. But {why}. Nothing was changed.\n"
                    "Put these lines at the end of /etc/ssh/sshd_config.d/50-fwagent.conf, then run: "
                    "systemctl reload ssh\n"
                    f"    Match User {name}\n"
                    "        AllowTcpForwarding local\n"
                    "        AllowStreamLocalForwarding no\n"
                    "        PermitOpen any\n"
                    "        PermitTTY no\n"
                    "        X11Forwarding no\n"
                    "        AllowAgentForwarding no\n"
                    "        PermitUserRC no\n"
                    "        ForceCommand /usr/sbin/nologin")

    def _web_port_problem(self) -> str | None:
        """Why the status-page port must not be opened on the WAN port: something other than the
        status-page service is listening on it (and would be exposed instead of the page), or
        that can't be checked. Nothing listening yet is fine."""
        port = self.config.web_port
        try:
            listening = self.sys.run(["ss", "-H", "-ltnp"], check=True, mutating=False)
        except EngineError:
            return "it could not be checked which program is listening on that port"
        rows = [l for l in listening.splitlines() if len(l.split()) >= 4 and l.split()[3].endswith(f":{port}")]
        if not rows:
            return None
        # The page service is recognised by its process id, not by its name: any other program
        # written in Python would look the same.
        page = self.sys.run(["systemctl", "show", "fwagent-web", "-p", "MainPID", "--value"],
                            check=False, mutating=False).strip()
        for row in rows:
            owners = re.findall(r'\("([^"]+)",pid=(\d+)', row)  # every owner: a socket can be shared
            if not owners:
                return "something is listening on that port and it could not be told which program"
            for prog, pid in owners:
                if not page.isdigit() or page == "0" or pid != page:
                    return (f"the program {prog} is listening on that port and it is not the status-page service "
                            "(fwagent-web), so it would be exposed instead of the page")
        return None

    def _addresses(self, name: str) -> list[str] | None:
        """Every IPv4 and IPv6 address on a network port (link-local ones left out). An empty
        list means the port has none; None means the question could not be answered."""
        raw = self.sys.run(["ip", "-j", "addr", "show", "dev", name], check=False, mutating=False)
        try:
            data = json.loads(raw) if raw.strip() else None
            if not data:
                return None
            out = []
            for a in data[0].get("addr_info", []):
                if a.get("family") in ("inet", "inet6") and not ipaddress.ip_address(a["local"]).is_link_local:
                    out.append(a["local"])
            return out
        except (ValueError, KeyError, TypeError, AttributeError, IndexError):
            return None

    # What `sshd -T` must report for a connection arriving on the WAN side: no way in without a key.
    _KEY_ONLY = ("passwordauthentication", "kbdinteractiveauthentication", "hostbasedauthentication",
                 "gssapiauthentication", "permitemptypasswords")

    def _wan_ssh_password_problem(self, settings: dict | None = None, live: bool = False) -> str | None:
        """Why SSH on the WAN port is not key-only, or None if it is (or WAN SSH is off).

        Read-only: this never changes or reloads the SSH server. `settings` are admin settings
        (default: config.yaml as it is now). It asks the SSH server for the settings it would use
        for connections arriving on the WAN side; with `live`, it also asks the RUNNING server
        which login methods it offers, because settings on disk only count after a reload.
        Not being able to check is a problem, never a pass.

        SSH settings can differ by account (`Match User` / `Match Group`), so it asks about root
        and every person's account (user number PERSON_UID_MIN or more, except nobody; domain
        accounts mapped to large numbers included). System
        accounts below that are not asked about: asking costs one `sshd -T` per account and
        connection, and this runs on every Firewall and Overview page view."""
        s = settings or self._admin_settings()
        sources = s.get("wan_sources")
        if sources is None:
            return None
        wan_if, ports = s["wan_if"], list(s.get("admin_tcp_ports") or [])
        for prog in ("sshd", "ssh") if live else ("sshd",):
            if not self.sys.has(prog):
                return f"the program {prog} is missing, so the SSH server's settings could not be checked"
        real = self._addresses(wan_if)
        if real is None:
            return f"could not read the addresses of {wan_if}"
        try:
            people = [n for n, uid in self.sys.accounts_on_machine() if uid >= PERSON_UID_MIN and uid != NOBODY_UID]
        except EngineError as e:
            return f"could not list the accounts on this machine, so the SSH server's settings could not be checked ({e})"
        users = ["root"] + sorted(set(people) - {"root"})
        for name in users:
            if not ACCOUNT_NAME.fullmatch(name):
                return f"could not check the SSH server's settings for the account {name!r} (an unusual name)"
        nets = [ipaddress.ip_network(n) for n in sources]
        # Stand-in addresses are always asked about too: the rule is "every address except the
        # LAN address is key-only", and the WAN address can change later.
        for laddr in real + ["192.0.2.2", "2001:db8::2"]:
            version = ipaddress.ip_address(laddr).version
            clients = ["192.0.2.1" if version == 4 else "2001:db8::1"]
            clients += [str(n.network_address) for n in nets if n.version == version and n.prefixlen > 0]
            for port in ports:
                for client in clients:
                    for user in users:
                        spec = f"user={user},host=fwagent-check,addr={client},laddr={laddr},lport={port}"
                        try:
                            answer = self.sys.run(["sshd", "-T", "-C", spec], check=True, mutating=False)
                        except EngineError as e:
                            return f"could not check the SSH server's settings: {e}"
                        lines = {" ".join(line.lower().split()) for line in answer.splitlines()}
                        for key in self._KEY_ONLY:
                            if f"{key} no" not in lines:
                                who = "" if user == "root" else f" for the account {user}"
                                return (f"the SSH server would let someone in without a key ({key} is not 'no')"
                                        f"{who} on a connection to {laddr} port {port}")
        if live:
            if not real:
                # Settings on disk prove nothing until the server has been reloaded, and with no
                # address on the port there is no running server to ask. That is "could not check".
                return (f"the WAN port {wan_if} has no address yet, so the running SSH server could not be "
                        "checked there (connect the port, wait for its address, and try again)")
            for addr in real:
                for port in ports:
                    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
                           "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                           "-o", "ConnectTimeout=5", "-p", str(port), f"fwagent-check@{addr}"]
                    try:  # this login attempt offers nothing, so it always fails; the refusal lists what the server accepts
                        said = self.sys.run(cmd, check=True, mutating=False)
                    except EngineError as e:
                        said = str(e)
                    m = re.search(r"Permission denied \(([a-z0-9,\-]+)\)", said)
                    if not m:
                        return f"could not check the running SSH server on {addr} port {port}"
                    if m.group(1) != "publickey":
                        return (f"the running SSH server still offers {m.group(1).replace(',', ', ')} on {addr} "
                                f"port {port}: its settings were changed but it was not reloaded "
                                "(run: systemctl reload ssh)")
        return None

    def _tunnel_account_problem(self, settings: dict) -> str | None:
        """Why the account for SSH tunnels in `settings` (config.yaml now, or the record in force)
        can't be the one the firewall limits, or None. Read-only. When `settings` carries a user
        number, the account must still have it: one deleted or recreated since leaves the rules
        limiting a number that is no longer its own. Not being able to look is a problem too."""
        name = settings.get("tunnel_account")
        if name is None:
            return None
        try:
            info = self.sys.account_info(name)
        except EngineError as e:
            return f"the account {name} for SSH tunnels could not be looked up ({e})"
        recorded = settings.get("tunnel_uid")
        if recorded is not None and (info is None or info[0] != recorded):
            return self._tunnel_account_changed(name, recorded)
        if info is None:
            return f"there is no account named {name} on this machine"
        uid, groups = info
        if uid < PERSON_UID_MIN or uid == NOBODY_UID:
            return (f"the account {name} has user number {uid}, and an account for SSH tunnels needs a number "
                    f"of {PERSON_UID_MIN} or more (and not {NOBODY_UID}, which belongs to nobody)")
        if "sudo" in groups:
            return f"the account {name} is in the sudo group, so it could change the firewall itself"
        if recorded is None:
            # The rules name no number for it, so nothing limits the account (a failed first lookup
            # at init, or a record written that way): fail closed, never "looks fine now".
            return (f"the user number of the account {name} for SSH tunnels could not be looked up, "
                    "so the firewall would not limit it")
        return None

    # What `sshd -T` must report for the account for SSH tunnels: local TCP forwarding, nothing else.
    # A shell or a Unix-socket forward reaches the gateway without passing the firewall at all.
    _TUNNEL_ONLY = (("allowstreamlocalforwarding", "no"), ("allowtcpforwarding", "local"),
                    ("permittty", "no"), ("x11forwarding", "no"), ("allowagentforwarding", "no"),
                    ("permituserrc", "no"))

    def _tunnel_ssh_problem(self, settings: dict) -> str | None:
        """Why the SSH server would let the account for SSH tunnels do more than open TCP tunnels,
        or None if it would not (or tunnels are off). Read-only: asks `sshd -T` for that account
        on connections to every WAN address, the two stand-ins and the LAN address, on every admin
        port. Not being able to check is a problem, never a pass."""
        name = settings.get("tunnel_account")
        if name is None:
            return None
        if not self.sys.has("sshd"):
            return f"the program sshd is missing, so the SSH server's settings for the account {name} could not be checked"
        if not ACCOUNT_NAME.fullmatch(name):
            return f"could not check the SSH server's settings for the account {name!r} (an unusual name)"
        real = self._addresses(settings["wan_if"])
        if real is None:
            return f"could not read the addresses of {settings['wan_if']}"
        ports = list(settings.get("admin_tcp_ports") or [])
        if not ports:
            return (f"admin.tcp_ports is empty, so the SSH server's settings for the account {name} could not be "
                    "checked on any port")
        lan = ipaddress.ip_interface(settings["lan_address"])
        # A client on the LAN too: a `Match Address <LAN>` block can give the account more there.
        lan_client = next((str(h) for h in itertools.islice(lan.network.hosts(), 2) if h != lan.ip), None)
        for laddr in real + ["192.0.2.2", "2001:db8::2", str(lan.ip)]:
            v4 = ipaddress.ip_address(laddr).version == 4
            clients = ["192.0.2.1"] + ([lan_client] if lan_client else []) if v4 else ["2001:db8::1"]
            for port, client in itertools.product(ports, clients):
                spec = f"user={name},host=fwagent-check,addr={client},laddr={laddr},lport={port}"
                try:
                    answer = self.sys.run(["sshd", "-T", "-C", spec], check=True, mutating=False)
                except EngineError as e:
                    return f"could not check the SSH server's settings for the account {name}: {e}"
                said = {}
                for line in answer.splitlines():
                    key, _, value = line.strip().partition(" ")
                    said.setdefault(key.lower(), value.strip())
                where = f"for the account {name} on a connection to {laddr} port {port}"
                for key, want in self._TUNNEL_ONLY:
                    if said.get(key, "").lower() != want:
                        return f"{key} is {said.get(key, 'not reported')!r}, not {want!r}, {where}"
                if said.get("forcecommand", "none").lower() == "none":
                    return f"forcecommand is not set {where}, so it could open a shell"
        return None

    def _forwarding(self, on: bool) -> None:
        """Switch routing on or off. Raises if the kernel did not accept it: callers switching
        routing off must do so (and see it succeed) BEFORE they remove the rules."""
        self.sys.run(["sysctl", "-w", f"net.ipv4.ip_forward={1 if on else 0}"])

    def _remove_table(self) -> None:
        """Remove our table and verify it is gone. A table that is verifiably absent already is
        fine. If the check itself fails, the removal is still attempted, and it only counts as
        done once a working check no longer lists the table."""
        if self._table_state() is False:
            return
        self.sys.run(["nft", "delete", "table", "inet", TABLE], check=False)
        after = self._table_state()
        if after is False or self.sys.dry_run:  # a dry run removes nothing, so there is nothing to verify
            return
        if after is None:
            raise EngineError("could not check whether the firewall rules are still loaded "
                              "(`nft list tables` failed), so they may still be there")
        raise EngineError("the firewall rules could not be removed from the running system")

    def _table_state(self) -> bool | None:
        """True: our table is loaded. False: a query that worked does not list it (verified
        absent). None: the query itself failed, so nothing is known."""
        try:
            out = self.sys.run(["nft", "list", "tables"], mutating=False)
        except EngineError:
            return None
        return any(line.split() == ["table", "inet", TABLE] for line in out.splitlines())

    def _table_loaded(self) -> bool:
        return self._table_state() is True

    # ------------------------------------------------------------ confirmed file locations
    def _confirmed_paths(self) -> dict[str, Path] | None:
        """Where the rules file and dnsmasq file of the switched-on firewall live, as recorded
        when it was switched on. None if there is no (readable) record."""
        try:
            raw = json.loads((self.store.dir / ACTIVE_PATHS).read_text())
            return {"nft": Path(raw["nft"]), "dnsmasq": Path(raw["dnsmasq"])}
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _record_paths(self) -> None:
        atomic_write(self.store.dir / ACTIVE_PATHS, json.dumps(
            {"nft": str(self.config.nft_path), "dnsmasq": str(self.config.dnsmasq_path)}))

    def _adopt_paths_locked(self) -> bool:
        """A gateway switched on before this record existed: note the current locations, as long
        as both files are really there. Returns True if a record exists afterwards."""
        if self._confirmed_paths() is not None:
            return True
        if self.sys.dry_run or not self.is_activated() or self._init_marker() is not None:
            return False
        if self.pending_change():
            return False  # the files on disk are not confirmed yet
        if Path(self.config.nft_path).exists() and Path(self.config.dnsmasq_path).exists():
            self._record_paths()
            return True
        return False

    def _active_nft_path(self) -> Path:
        """The rules file the switched-on firewall was built from, even if config.yaml has
        since been edited to name another one."""
        known = self._confirmed_paths()
        return known["nft"] if known else Path(self.config.nft_path)

    def _refuse_if_paths_moved(self, rebuilding: bool = False) -> None:
        """Called under the lock, after config.yaml was re-read and before anything is staged or
        goes live. While the firewall is on, paths.nft_file and paths.dnsmasq_file must stay
        where they were when it was switched on: a backup taken at a new, empty location would
        make undoing the change look like "there was no firewall before", which removes the
        running rules and stops routing. For the same reason an ordinary change is refused when
        one of the recorded files has disappeared. `rebuilding=True` (`init`, `repair`) skips
        only that last check: those commands write both files again."""
        if self.sys.dry_run or not self.is_activated():
            return
        now = {"nft": Path(self.config.nft_path), "dnsmasq": Path(self.config.dnsmasq_path)}
        way_out = ("Put the old value back in config.yaml. To really move the files, switch the firewall "
                   "off (`fw-agent off`), edit config.yaml, then switch it on again (`fw-agent init`).")
        if self._adopt_paths_locked():
            known = self._confirmed_paths() or now
            for key, label in (("nft", "paths.nft_file"), ("dnsmasq", "paths.dnsmasq_file")):
                if os.path.abspath(str(known[key])) != os.path.abspath(str(now[key])):
                    raise EngineError(
                        f"{label} in config.yaml now says {now[key]}, but the firewall that is running was "
                        f"switched on with {known[key]}. Changing it while the firewall is on would leave "
                        f"the running rules with nothing to go back to, so nothing was changed. {way_out}")
            gone = [str(p) for p in known.values() if not p.exists()]
            if gone and not rebuilding:
                raise EngineError(
                    f"the firewall is switched on, but {' and '.join(gone)} is missing. Without it a change "
                    "could not be undone safely, so nothing was changed. Run `fw-agent init` to rebuild "
                    "the firewall's files from the saved rules, then try again.")
            return
        # No record (switched on by an older version) and at least one file is not where
        # config.yaml says. If rules are loaded, or that can't be checked, they came from somewhere else.
        missing = [str(p) for p in now.values() if not p.exists()]
        if missing and self._table_state() is not False:
            raise EngineError(
                f"config.yaml points to {' and '.join(missing)}, which does not exist, although the firewall "
                "is switched on. If paths.nft_file or paths.dnsmasq_file was edited, that would leave the "
                f"running rules with nothing to go back to, so nothing was changed. {way_out}")

    # ------------------------------------------------------------ reading
    # ------------------------------------------------------------ admin settings in force
    def _admin_settings(self, config: Config | None = None) -> dict:
        """The settings that decide who can administer the gateway and from where, as config.yaml
        has them now."""
        c = config or self.config
        return {"wan_if": c.wan_if, "lan_if": c.lan_if, "lan_address": c.lan_address,
                "admin_tcp_ports": sorted(set(c.admin_tcp_ports)), "web_port": c.web_port,
                "wan_sources": c.wan_sources, "wan_status_page": c.wan_status_page,
                "tunnel_account": c.tunnel_account, "tunnel_uid": c.tunnel_uid}

    @staticmethod
    def _admin_differs(now: dict, was: dict) -> list[str]:
        """The admin settings that differ between two records. A key a record lacks reads as
        None, so a record written before a setting existed matches a config that leaves it off."""
        keys = list(now) + [k for k in was if k not in now]
        return [k for k in keys if now.get(k) != was.get(k)]

    def _confirmed_admin(self) -> dict | None:
        """The admin settings the running firewall was switched on with: recorded inside
        `init-confirmed` in the same step that confirms `fw-agent init`. None when the gateway is
        off, or was switched on by a version that did not record them."""
        if not self.is_activated():
            return None
        try:
            marker = json.loads((self.store.dir / "init-confirmed").read_text())
        except (OSError, ValueError):
            return None
        admin = marker.get("admin") if isinstance(marker, dict) else None
        return admin if isinstance(admin, dict) else None

    @staticmethod
    def _tunnel_account_changed(name: str, uid: int | None, repairing: bool = False) -> str:
        """Why an account for SSH tunnels that changed since `fw-agent init` blocks changes, and the
        ways out. While a repair is due `init` refuses, so from `repair` only the ways that work then."""
        said = (f"the account {name} for SSH tunnels was deleted or recreated since fw-agent init, so the "
                "firewall no longer limits it. ") if uid is not None else (
                f"the account {name} for SSH tunnels is not the one the firewall limits. ")
        number = (f"Give it user number {uid} again (sudo usermod -u {uid} {name}, or sudo useradd -u {uid} {name} "
                  "if it is gone)") if uid is not None else "Recreate it"
        if repairing:
            return (said + f"{number} and run fw-agent repair again, or restart the gateway (it puts the confirmed "
                    "rules back at boot). Only after that can fw-agent init switch to other settings.")
        return said + f"{number}, or remove admin.tunnel_account from config.yaml and run fw-agent init."

    def _refuse_if_admin_changed(self, repairing: bool = False) -> None:
        """An ordinary change must never switch admin access on, off or elsewhere: its approval
        text only describes rules. Admin settings change with `fw-agent init`, which is tested
        with a new connection and confirmed with a typed yes."""
        if self.sys.dry_run:
            return
        now, was = self._admin_settings(), self._confirmed_admin()
        if was is None:
            # Switched on before these settings were recorded: only WAN access is refused,
            # because that is new and can only have come from an edit made since.
            if now["tunnel_account"] is not None:
                raise EngineError("config.yaml switches on SSH tunnels (admin.tunnel_account), which are not in "
                                  "force yet. Run fw-agent init to switch to the new settings; nothing was changed.")
            if now["wan_sources"] is None and not now["wan_status_page"]:
                return
            raise EngineError("config.yaml switches on admin access from the WAN port, which is not in force "
                              "yet. Run fw-agent init to switch to the new settings; nothing was changed.")
        differs = self._admin_differs(now, was)
        name = now["tunnel_account"]
        if name is not None and name == was.get("tunnel_account") and "tunnel_uid" in differs:
            # Same account name, another number (or none): the rules in force limit a number
            # that is no longer this account's.
            raise EngineError(self._tunnel_account_changed(name, was.get("tunnel_uid"), repairing)
                              + " Nothing was changed.")
        names = {"wan_if": "network.wan_interface", "lan_if": "network.lan_interface",
                 "lan_address": "network.lan_address", "admin_tcp_ports": "admin.tcp_ports",
                 "web_port": "admin.web_port", "wan_sources": "admin.wan_sources",
                 "wan_status_page": "admin.wan_status_page", "tunnel_account": "admin.tunnel_account",
                 "tunnel_uid": "admin.tunnel_account"}
        changed = list(dict.fromkeys(names.get(k, k) for k in differs))
        if changed:
            raise EngineError(f"config.yaml has new admin settings ({', '.join(changed)}) that are not in force "
                              "yet. Run fw-agent init to switch to the new settings; nothing was changed.")

    # ------------------------------------------------------------ status page: HTTPS
    CERT_DAYS = 5475  # 15 years: nobody renews a lab gateway's self-made certificate

    def page_scheme(self) -> str:
        """The status page is HTTPS-only on a real gateway (the test doubles serve plain HTTP)."""
        return "https" if self.sys.ties_ports and not self.sys.dry_run else "http"

    def certificate_fingerprint(self) -> str | None:
        """SHA-256 fingerprint of the status page's certificate, written the way browsers show it,
        so the owner can check on first visit that they reached this gateway. None if there is none."""
        try:
            der = ssl.PEM_cert_to_DER_cert(self.config.tls_cert_path.read_text())
        except (OSError, ValueError):
            return None
        return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())

    def ensure_certificate(self) -> tuple[Path, Path]:
        """Make the status page's certificate and private key if there is no usable pair yet.
        Self-made (nobody vouches for it, so browsers warn), a server certificate valid for 15
        years. An existing usable pair is kept, so the fingerprint stays the same. A private key
        that others could read is never used. Runs under the state lock, so two processes
        starting at once end up with one and the same pair."""
        cert, key = self.config.tls_cert_path, self.config.tls_key_path
        with self._lock():
            if self._certificate_usable(cert, key):
                return cert, key
            for folder in {cert.parent, key.parent}:
                if not folder.exists():
                    # A folder made here is private. One that already exists (it may be shared
                    # with other software) keeps its permissions.
                    folder.mkdir(parents=True, mode=0o700)
                    os.chmod(folder, 0o700)
            host = re.sub(r"[^A-Za-z0-9.\-]", "", os.uname().nodename)[:60] or "gateway"
            tag = secrets.token_hex(6)
            tmp_cert, tmp_key = cert.with_name(f".{cert.name}.{tag}"), key.with_name(f".{key.name}.{tag}")
            try:
                os.close(os.open(tmp_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))  # private from the first moment
                self.sys.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                              "-nodes", "-sha256", "-days", str(self.CERT_DAYS), "-subj", f"/CN={host}",
                              "-addext", f"subjectAltName=DNS:{host},IP:{self.config.lan_ip}",
                              "-addext", "basicConstraints=critical,CA:FALSE",
                              "-addext", "keyUsage=critical,digitalSignature",
                              "-addext", "extendedKeyUsage=serverAuth",
                              "-keyout", str(tmp_key), "-out", str(tmp_cert)], check=True)
                os.chmod(tmp_key, 0o600)
                os.replace(tmp_key, key)
                os.replace(tmp_cert, cert)
                fsync_dir(key.parent)
            except (OSError, EngineError) as e:
                raise EngineError(f"could not make the status page's certificate: {e}") from e
            finally:
                for leftover in (tmp_cert, tmp_key):
                    leftover.unlink(missing_ok=True)
            return cert, key

    @staticmethod
    def _certificate_usable(cert: Path, key: Path) -> bool:
        """True for a matching pair whose private key only its owner can read. False when there
        is no usable pair (missing, half there, mismatched). A key that exists but is readable by
        others, or is not this user's own regular file, is an error: it is neither used nor
        silently replaced."""
        try:
            info = os.lstat(key)
        except OSError:
            return False
        import stat
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise EngineError(f"the status page's private key {key} is readable by others, or is not a plain "
                              "file owned by this user. Fix it (chmod 600), or delete it and its certificate "
                              "so a new pair is made. The page was not started.")
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
            return True
        except (OSError, ssl.SSLError, ValueError):
            return False

    def _wan_admin_status(self) -> dict:
        """What is enforced for admin access from the WAN port (not what config.yaml says now)."""
        was = self._confirmed_admin()
        out = {"ssh_sources": None, "status_page": False, "config_differs": False, "ssh_problem": None,
               "tunnel_account": None, "tunnel_problem": None}
        if was is None:
            return out
        if was.get("wan_sources") is not None:
            out["ssh_sources"] = replace(self.config, wan_sources=list(was["wan_sources"])).wan_sources_plain
        out["status_page"] = bool(was.get("wan_status_page"))
        out["config_differs"] = bool(self._admin_differs(self._admin_settings(), was))
        out["tunnel_account"] = was.get("tunnel_account")
        out["tunnel_problem"] = self._tunnel_account_problem(was)
        if not self.sys.dry_run:
            # Checked against what is in force, and only by reading settings: looking at the
            # status never knocks on the running SSH server and never closes the port.
            out["ssh_problem"] = self._wan_ssh_password_problem(was)
            out["tunnel_problem"] = out["tunnel_problem"] or self._tunnel_ssh_problem(was)
        return out

    def page_state(self) -> str:
        """One word for the status page banner: "protecting", "off" or "attention". Read-only and
        cheap: never runs sshd or builds the full status. Any error means "attention"."""
        try:
            if self.off_unfinished():
                return "off"
            if self._init_marker() is not None:
                # A switch-on is waiting for confirmation: rules may be live that nothing on
                # the page describes yet (first activation or reload alike).
                return "attention"
            if not self.is_activated():
                return "off"
            if self._table_state() is not True or self.needs_repair():
                return "attention"
            was = self._confirmed_admin()
            if was is not None and self._tunnel_account_problem(was):  # the account only: no sshd here
                return "attention"
            return "protecting"
        except Exception:
            return "attention"

    def settings_view(self) -> dict:
        """The settings the status page shows. Read-only; holds no secrets or file locations."""
        c = self.config
        record = self._confirmed_admin()
        now = self._admin_settings()
        chosen = record if record is not None else now
        sources = chosen.get("wan_sources")
        admin = {
            "wan_if": chosen.get("wan_if"), "lan_if": chosen.get("lan_if"),
            "lan_address": chosen.get("lan_address"),
            "admin_tcp_ports": list(chosen.get("admin_tcp_ports") or []),
            "web_port": chosen.get("web_port"),
            "wan_sources_plain": "" if sources is None
            else replace(c, wan_sources=list(sources)).wan_sources_plain,
            "wan_status_page": bool(chosen.get("wan_status_page")),
            "tunnel_account": chosen.get("tunnel_account"),
        }
        activated = self.is_activated()
        why_not = None if record is not None else ("no_record" if activated else "off")
        built = None
        if activated:
            try:
                paths = self._confirmed_paths() or {}
                nft_file = Path(paths.get("nft", c.nft_path))
                dns_file = Path(paths.get("dnsmasq", c.dnsmasq_path))
                pol = self.policy()
                # Admin settings change only with fw-agent init (rule 36), so compare with the
                # ones in force: an edit to them alone must not read as "takes effect next change".
                built_cfg = c
                if record is not None:
                    names = ("wan_if", "lan_if", "lan_address", "admin_tcp_ports", "web_port",
                             "wan_sources", "wan_status_page")
                    built_cfg = replace(c, **{k: record[k] for k in names if k in record},
                                        # a record from before tunnels existed: they were off
                                        tunnel_account=record.get("tunnel_account"),
                                        tunnel_uid=record.get("tunnel_uid"))
                built = (nft_file.read_text() == compile_nft(pol, built_cfg)
                         and dns_file.read_text() == compile_dnsmasq(pol, built_cfg))
            except Exception:
                built = None
        return {
            "admin": admin,
            "admin_in_force": record is not None,
            "admin_why_not": why_not,
            "admin_differs": record is not None and bool(self._admin_differs(now, record)),
            "dhcp_range": c.dhcp_range,
            "upstream_dns": list(c.upstream_dns),
            "devices": [{"name": d.name, "mac": d.mac, "ip": d.ip}
                        for d in sorted(c.devices.values(), key=lambda d: d.name)],
            "allow_quic": c.allow_quic, "log_blocked": c.log_blocked,
            "chat_can_apply": c.chat_can_apply, "rollback_seconds": c.rollback_seconds,
            "built_matches": built,
            "init_pending": self._init_marker() is not None,
        }

    def policy(self) -> Policy:
        return self.store.load_policy()

    def rules_text(self) -> list[str]:
        return [f"[{r.id}] {describe_rule(r)}" for r in self.policy().rules] or ["(no allow rules: everything is blocked)"]

    def _entry(self, change_id: str) -> dict | None:
        return next((e for e in self.store.history() if e["id"] == change_id), None)

    def pending_change(self) -> dict | None:
        for e in reversed(self.store.history()):
            if e.get("status") in OPEN_STATES:
                return e
        return None

    def needs_repair(self) -> list[dict]:
        return [e for e in self.store.history() if e.get("status") == NEEDS_REPAIR]

    def _refuse_if_broken(self) -> None:
        bad = self.needs_repair()
        if bad:
            raise EngineError(
                f"undoing change {bad[-1]['id']} did not fully reach the running firewall "
                f"({bad[-1].get('rollback_error', 'unknown error')}). Run `fw-agent repair` first.")

    def is_activated(self) -> bool:
        """True if the firewall is switched on. A recorded switch-off (`off-pending`) wins over
        `init-confirmed`: if `fw-agent off` was cut short between writing one marker and removing
        the other, the gateway counts as off everywhere (boot, recovery, status, changes)."""
        return (self.store.dir / "init-confirmed").exists() and not self._off_pending()

    def _off_pending(self) -> bool:
        return (self.store.dir / "off-pending").exists()

    def _init_marker(self) -> dict | None:
        p = self.store.dir / "init-pending"
        if not p.exists():
            return None
        try:
            m = json.loads(p.read_text())
            return m if isinstance(m, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    # ------------------------------------------------------------ propose
    def _enforced_hash(self, policy: Policy) -> str:
        """Fingerprint of exactly what the firewall and DNS server would be given for this policy
        under the current config.yaml. A proposal carries it, so the approval a person gave
        can't be applied to something different after a config edit."""
        text = compile_nft(policy, self.config) + "\0" + compile_dnsmasq(policy, self.config)
        return hashlib.sha256(text.encode()).hexdigest()[:16]

    def credentials(self) -> tuple[str, str]:
        """The status page's current login settings, re-read from config.yaml. Raises if they
        can't be read: callers must then refuse the request."""
        with self._lock():
            self._reload_config()
            if not self.config.web_password_hash:
                raise EngineError("no status-page password is set in config.yaml")
            return self.config.web_user, self.config.web_password_hash

    def _check_compiles(self, policy: Policy) -> None:
        problems = dnsmasq_problems(compile_dnsmasq(policy, self.config))
        if problems:
            raise PolicyError("; ".join(problems))

    lease_file = Path("/var/lib/misc/dnsmasq.leases")
    hosts_file = Path("/etc/hosts")

    def _neighbors(self):
        output = self.sys.run(["ip", "-4", "neigh", "show", "dev", self.config.lan_if],
                              check=True, mutating=False)
        neighbors = {}
        for line in output.splitlines():
            parts = line.split()
            if "lladdr" in parts and parts.index("lladdr") + 1 < len(parts):
                neighbors[parts[0]] = parts[parts.index("lladdr") + 1].lower()
        return neighbors

    def _local_hosts(self):
        hosts = {}
        for line in self.hosts_file.read_text().splitlines():
            parts = line.split("#", 1)[0].lower().split()
            for name in parts[1:]:
                hosts[name] = parts[0]
        return hosts

    def lan_inventory(self):
        with self._lock():
            self._reload_config()
            pol = self.policy()
            cfg = self.config
            leases = self._leases()
            neighbors = self._neighbors()
            local_hosts = self._local_hosts()
        admin = [asdict(d) for d in cfg.devices.values()]
        occupied = (set(leases) | set(neighbors) | {d["ip"] for d in admin}
                    | {r["ip"] for r in pol.reservations.values()} | set(pol.dns_records.values())
                    | set(local_hosts.values()) | {cfg.lan_ip})
        network = ipaddress.ip_network(cfg.lan_network)
        pool = tuple(map(ipaddress.IPv4Address, cfg.dhcp_range)) if cfg.dhcp_range else None
        candidate = int(network.network_address) + 1
        while candidate < int(network.broadcast_address):
            if pool and int(pool[0]) <= candidate <= int(pool[1]):
                candidate = int(pool[1]) + 1
                continue
            if str(ipaddress.IPv4Address(candidate)) not in occupied:
                break
            candidate += 1
        low = str(ipaddress.IPv4Address(candidate)) if candidate < int(network.broadcast_address) else None
        return {"admin_devices": admin, "reservations": pol.reservations, "dns_records": pol.dns_records,
                "leases": leases, "neighbors": neighbors, "dhcp_range": cfg.dhcp_range,
                "lan": self._iface(cfg.lan_if), "next_low_ip": low,
                "note": "The suggested IP excludes known allocations. Offline static clients may be unknown."}

    def _check_live_lan(self, before, after):
        changes = [change for change in lan_changes(before, after) if change[3] is not None]
        if not changes:
            return
        leases = self._leases()
        neighbors = self._neighbors()
        local_hosts = self._local_hosts()
        for kind, key, _, value in changes:
            if kind == "reservation":
                ip, hostname = value["ip"], value["hostname"]
                for owner in (leases.get(ip, {}).get("mac"), neighbors.get(ip)):
                    if owner and owner != key:
                        raise PolicyError(f"{ip} is in use by {owner}")
            else:
                ip, hostname = value, key
            if hostname in local_hosts or hostname == os.uname().nodename.lower():
                raise PolicyError(f"{hostname} belongs to the gateway hosts configuration")
            if kind == "reservation" and ip in local_hosts.values():
                raise PolicyError(f"{ip} appears in the gateway hosts configuration")
            for addr, lease in leases.items():
                if lease["name"].lower() != hostname or addr == ip:
                    continue
                owner = key if kind == "reservation" else next(
                    (mac for mac, r in after.reservations.items() if r == {"hostname": hostname, "ip": ip}), None)
                if owner != lease["mac"]:
                    raise PolicyError(f"{hostname} is leased at {addr} by {lease['mac']}")

    # The only extra fields a proposal may carry: a rule-set switch's kind and what it is bound to.
    PROPOSAL_EXTRAS = frozenset({"kind", "set_id", "set_name", "set_file_hash", "config_fingerprint"})

    def propose(self, ops: list[dict], summary: str, command: str = "", via: str = "cli",
                expected_base: Policy | None = None, _extra: dict | None = None) -> dict:
        if not isinstance(ops, list) or not ops:
            raise PolicyError("a change needs at least one operation")
        extra = dict(_extra or {})
        unknown = sorted(set(extra) - self.PROPOSAL_EXTRAS)
        if unknown:  # never a way to override the fields computed below
            raise ValueError(f"unknown proposal fields: {unknown}")
        command = clean_text(command, 500)
        with self._lock():
            self._reload_config()  # describe and check against the settings as they are now
        before = self.policy()
        if expected_base is not None and before != expected_base:
            raise EngineError("policy changed while preparing undo; retry the undo")
        after = apply_ops(before, ops, source=command)
        warnings = validate_policy(after, self.config)
        self._check_live_lan(before, after)
        if any(kind == "reservation" and new for kind, _, _, new in lan_changes(before, after)):
            warnings.append("Offline static devices may be unknown. The client receives its reserved IP on DHCP renewal.")
            if self._iface(self.config.lan_if)["state"] != "up":
                warnings.append("LAN link is down or unavailable; address use on the wire cannot be verified.")
        self._check_compiles(after)
        prop = {
            **extra,  # e.g. a rule-set switch's kind and set binding, saved with it in one write
            "id": new_id(),
            "created_at": now_iso(),
            "summary": clean_text(summary, 300) or "(no summary)",
            "command": command,
            "via": clean_text(via, 20),
            "ops": ops,
            "base_hash": _policy_hash(before),
            "enforced_hash": self._enforced_hash(after),
            "diff": describe_diff(before, after),
            "warnings": warnings,
            "state": "waiting",  # waiting -> applied | discarded
        }
        self.store.save_proposal(prop)
        return prop

    def open_proposals(self) -> list[dict]:
        """Proposals still waiting for a human, newest first (stale or expired ones excluded)."""
        try:
            with self._lock():
                self._reload_config()  # judge them against the settings as they are now
        except EngineError:
            return []  # settings unreadable: offer nothing for approval
        current = _policy_hash(self.policy())
        out = []
        for p in self.store.list_proposals():
            created = _parse(p.get("created_at"))
            if p.get("state", "waiting") != "waiting" or p.get("applied"):
                continue
            if p.get("kind", "change") != "change":  # rule-set proposals: their own staleness checks
                try:
                    if p.get("kind") in self.SET_KINDS and self._set_proposal_problem(p) is None:
                        out.append(p)
                except (PolicyError, KeyError, TypeError):
                    pass
                continue
            if created and _now() - created > PROPOSAL_TTL:
                continue
            if p.get("base_hash") != current:
                continue
            try:  # hide proposals a config edit has made inaccurate
                if p.get("enforced_hash") != self._enforced_hash(apply_ops(self.policy(), p["ops"], source=p.get("command", ""))):
                    continue
            except (PolicyError, KeyError, TypeError):
                continue
            out.append(p)
        return sorted(out, key=lambda p: p.get("created_at", ""), reverse=True)

    def discard(self, proposal_id: str) -> None:
        with self._lock():
            prop = self.store.load_proposal(proposal_id)
            if prop.get("state", "waiting") == "waiting":
                prop["state"] = "discarded"
                self.store.save_proposal(prop)

    # ------------------------------------------------------------ rule sets: save and delete
    # Saving or deleting a set changes a file in `paths.sets_dir` and nothing live, so it does not
    # need the gateway on and is not blocked by an open change. It is a proposal of its own kind,
    # approved by a person (rule 4) through `approve_set_change`, never through `apply()`.
    SET_KINDS = ("save_set", "delete_set")

    def _set_proposal(self, kind: str, summary: str, via: str, s: rulesets.RuleSet, diff: list[str],
                      warnings: list[str], **extra) -> dict:
        prop = {
            "id": new_id(), "created_at": now_iso(), "kind": kind,
            "summary": clean_text(summary, 300), "command": "", "via": clean_text(via, 20),
            "set": {"id": s.id, "name": s.name, "rules": rulesets._rule_dicts(s.rules)},
            "replaces_hash": rulesets.file_hash(self.config.sets_dir, s.id),
            "diff": diff, "warnings": warnings, "state": "waiting", **extra,
        }
        self.store.save_proposal(prop)
        return prop

    def _set_rules_text(self, rules) -> list[str]:
        return [f"  {describe_rule(r, full=True)}" for r in rules] or ["  (no rules: everything is blocked)"]

    def propose_set_save(self, set_id: str, name: str, rules: list[dict], via: str = "cli",
                         _base: Policy | None = None) -> dict:
        """Propose saving `rules` as the set `set_id`. Checked as if the set were applied now: the
        live policy with its allow rules replaced (rule 5), compiled and checked by dnsmasq's rules."""
        if set_id == rulesets.EMPTY_ID:
            raise rulesets.SetError("the built-in set cannot be saved over; choose another id")
        rulesets._check_id(set_id)
        rulesets._check_name(name)
        if not isinstance(rules, list):
            raise PolicyError("a rule set's rules must be a list")
        with self._lock():
            self._reload_config()  # describe and check against the settings as they are now
        self._refuse_if_reset_unfinished()
        before = self.policy() if _base is None else _base
        after = apply_ops(before, [{"op": "replace_all", "rules": rules}], source="")
        warnings = validate_policy(after, self.config)
        self._check_compiles(after)
        typed = tuple(_rule_from_op(d) for d in rulesets._rule_dicts(after.rules))
        s = rulesets.RuleSet(id=set_id, name=name, rules=typed,
                             saved_at="", saved_via="", config_fingerprint="")
        existing, _ = rulesets.load_all(self.config.sets_dir, self.config)
        same = [x.name for x in existing if x.id != set_id and rulesets.comparable(x.rules) == rulesets.comparable(s.rules)]
        if same:
            warnings.append(f'These rules are the same as the rule set "{same[0]}".')
        old = next((x for x in existing if x.id == set_id), None)
        replacing = rulesets.file_hash(self.config.sets_dir, set_id) is not None
        diff = [f'{"Replace" if replacing else "Save"} rule set "{name}"', "New rules:" if replacing else "Rules:",
                *self._set_rules_text(s.rules)]
        if replacing:
            diff += ["Old rules:", *(self._set_rules_text(old.rules) if old else
                                     ["  (the saved file could not be read; it will be replaced)"])]
        extra = {"config_fingerprint": rulesets.config_fingerprint(s.rules, self.config)}
        if _base is not None:
            extra["base_hash"] = _policy_hash(_base)
        return self._set_proposal("save_set", f'{"Replace" if replacing else "Save"} rule set "{name}"', via, s,
                                  diff, warnings, **extra)

    def propose_set_save_live(self, set_id: str, name: str, via: str = "cli") -> dict:
        """Propose saving the live allow rules, as they are now, as a set. Stale once they change."""
        live = self.policy()
        rules = [{k: v for k, v in asdict(r).items() if k not in ENGINE_FIELDS} for r in live.rules]
        return self.propose_set_save(set_id, name, rules, via=via, _base=live)

    def propose_set_delete(self, set_id: str, via: str = "cli") -> dict:
        if set_id == rulesets.EMPTY_ID:
            raise rulesets.SetError("the built-in set cannot be deleted")
        with self._lock():
            self._reload_config()
        self._refuse_if_reset_unfinished()
        s = rulesets.load(self.config.sets_dir, set_id, self.config)
        diff = [f'Delete rule set "{s.name}"', "Its rules:", *self._set_rules_text(s.rules)]
        return self._set_proposal("delete_set", f'Delete rule set "{s.name}"', via, s, diff, [])

    def _set_proposal_problem(self, prop: dict) -> str | None:
        """Why a set proposal can no longer be approved, or None. Reads only."""
        if prop.get("kind") not in self.SET_KINDS:
            return "this is not a rule set proposal"
        if prop.get("applied") or prop.get("state", "waiting") != "waiting":
            return "this proposal was already approved or discarded"
        created = _parse(prop.get("created_at"))
        if not created or _now() - created > PROPOSAL_TTL:
            return "this proposal is more than 24 hours old; propose it again"
        set_id = prop["set"]["id"]
        if rulesets.file_hash(self.config.sets_dir, set_id) != prop.get("replaces_hash"):
            return "the set was changed since this was proposed; propose it again"
        if "base_hash" in prop and _policy_hash(self.policy()) != prop["base_hash"]:
            return "the live rules changed since this was proposed; propose it again"
        if prop["kind"] == "save_set":
            rules = tuple(_rule_from_op(r) for r in prop["set"]["rules"])
            if rulesets.config_fingerprint(rules, self.config) != prop.get("config_fingerprint"):
                return ("config.yaml was edited since this was proposed, and that changes what these rules "
                        "would do. The approval text may no longer be accurate; propose it again.")
        return None

    def approve_set_change(self, proposal_id: str, approved_by: str, origin: str = "human") -> dict:
        """Carry out a save or delete a person approved. Returns the history entry."""
        if origin not in ("human", "chat"):  # the status page can never save or delete a set
            raise EngineError("saving or deleting a rule set needs the owner's yes at the command line or in chat")
        with self._lock():
            if origin == "chat":
                self._require_chat_permission()
            self._reload_config()
            self._refuse_if_reset_unfinished()
            prop = self.store.load_proposal(proposal_id)
            if prop.get("kind", "change") not in self.SET_KINDS:
                raise EngineError("this proposal is a change to the rules; apply it with `fw-agent approve`")
            try:
                problem = self._set_proposal_problem(prop)
            except (PolicyError, KeyError, TypeError) as e:
                raise EngineError(f"this proposal can't be read ({e}); propose it again") from e
            if problem:
                raise EngineError(problem)
            folder = self.config.sets_dir
            saving = prop["kind"] == "save_set"
            if saving:
                rules = tuple(_rule_from_op(r) for r in prop["set"]["rules"])
                after = apply_ops(self.policy(), [{"op": "replace_all", "rules": prop["set"]["rules"]}])
                validate_policy(after, self.config)
                self._check_compiles(after)
                self._unstage(*self._prepare(after))  # nft -c and dnsmasq --test, as on apply
                s = rulesets.RuleSet(id=prop["set"]["id"], name=prop["set"]["name"], rules=rules,
                                     saved_at=now_iso(), saved_via=prop.get("via", ""),
                                     config_fingerprint=rulesets.config_fingerprint(rules, self.config))
            entry = {
                "id": prop["id"], "time": now_iso(), "kind": prop["kind"], "summary": prop["summary"],
                "command": "", "via": prop.get("via", ""), "approved_by": clean_text(approved_by, 60),
                "diff": prop["diff"], "status": "saving" if saving else "deleting",
                "set_id": prop["set"]["id"], "set_name": prop["set"]["name"],
            }
            self.store.append_history(entry)  # recorded before the file is touched (rule 11)
            prop["applied"] = True
            prop["state"] = "applied"
            self.store.save_proposal(prop)
            try:
                if saving:
                    rulesets.write(folder, s)
                else:
                    rulesets.remove(folder, prop["set"]["id"])
            except Exception as e:
                self.store.update_history(prop["id"], status="failed", error=str(e), failed_at=now_iso())
                raise EngineError(f"the rule set file could not be {'written' if saving else 'deleted'}: {e}") from e
            entry["status"] = "saved" if saving else "deleted"
            self.store.update_history(prop["id"], status=entry["status"])
        return entry

    def rule_sets(self) -> dict:
        """The saved sets, which one the live rules match (None: none) and files left out. Never raises.
        Each set has its rules in plain English (`rules`), as the typed rule objects
        `propose_set_save` takes (`typed_rules`, to save it again exactly), and whether the current
        settings would make something different of them than when it was saved
        (`needs_saving_again`: switching to it is refused until it is saved again)."""
        try:
            sets, problems = rulesets.load_all(self.config.sets_dir, self.config)
            current = rulesets.in_force(self.policy(), sets)
            out = [{"id": s.id, "name": s.name, "rules": [describe_rule(r, full=True) for r in s.rules],
                    "typed_rules": rulesets._rule_dicts(s.rules),
                    "needs_saving_again": s.id != rulesets.EMPTY_ID
                    and rulesets.config_fingerprint(s.rules, self.config) != s.config_fingerprint}
                   for s in sets]
        except Exception as e:  # status must never fail because of the sets folder
            return {"sets": [], "in_force": None, "problems": [f"the rule sets could not be read ({e})"]}
        return {"sets": out, "in_force": current.id if current else None, "problems": problems}

    # ------------------------------------------------------------ rule sets: switching (status page)
    # A switch replaces the live allow rules with a saved set's. It is a `replace_all` proposal of
    # kind "switch", applied at once by `apply(origin="page")` and kept by the gateway's own keep
    # checks instead of the rollback timer: a set holds outbound allow rules only, so it can't
    # change admin access. Nothing but `switch_to_set` makes or applies such a proposal.
    SET_CHANGED = "This set was changed since you opened this page. Reload it and try again."
    SETTINGS_CHANGED = "Gateway settings have changed since this set was saved; save it again."
    RULES_CHANGED = "The rules changed since you opened this page. Nothing was changed."

    def policy_hash(self) -> str:
        """Fingerprint of the live policy, for the page to send back with a switch."""
        return _policy_hash(self.policy())

    def _require_page_permission(self) -> None:
        """The status page may switch sets only while config.yaml says so right now (like rule 22).
        Called under the lock."""
        self._reload_config()
        if not self.config.status_page_can_switch_sets:
            raise EngineError("switching rule sets from the status page is turned off "
                              "(status_page_can_switch_sets in config.yaml), so nothing was changed")

    def switch_blocked(self) -> str | None:
        """Why the status page can't switch sets right now, or None. Reads only."""
        try:
            if not self.config.status_page_can_switch_sets:
                return ("Switching rule sets from this page is turned off "
                        "(status_page_can_switch_sets in config.yaml).")
            if self.reset_unfinished():
                return "A reset of the gateway has not finished."
            if self.off_unfinished():
                return "The firewall is being switched off and that has not finished."
            if self._init_marker() is not None:
                return "A switch-on is waiting for confirmation."
            if not self.is_activated():
                return "The firewall is off."
            if self.needs_repair():
                return "A change needs repair on the gateway (fw-agent repair)."
            pend = self.pending_change()
            if pend:
                return f"Change {pend['id']} is waiting for confirmation."
            if self.page_state() != "protecting":
                return "The firewall is not protecting right now."
        except Exception as e:  # reads only; anything unreadable blocks
            return f"The gateway's state could not be read ({e.__class__.__name__})."
        return None

    def _set_binding(self, set_id: str) -> tuple[rulesets.RuleSet, str]:
        """The set as its file says now, and the hash of that file ("builtin" for the built-in set)."""
        try:
            s = rulesets.load(self.config.sets_dir, set_id, self.config)
        except (PolicyError, ValueError, TypeError) as e:
            raise EngineError(f"this rule set can't be used ({e}). Nothing was changed.") from e
        file_hash = "builtin" if set_id == rulesets.EMPTY_ID else rulesets.file_hash(self.config.sets_dir, set_id)
        if file_hash is None:
            raise EngineError(self.SET_CHANGED)
        return s, file_hash

    def _routing_state(self) -> str:
        return self.sys.run(["sysctl", "-n", "net.ipv4.ip_forward"], check=False, mutating=False).strip()

    def _check_switch_locked(self, prop: dict, before: Policy) -> None:
        """Under the lock, after config was re-read: only `replace_all`, the set file is the one the
        page showed, what the config adds to its rules is what was saved, and the gateway is
        loaded and routing (rule 21) before anything goes live."""
        if not all(isinstance(op, dict) and op.get("op") == "replace_all" for op in prop["ops"]):
            raise EngineError("the status page can only replace the allow rules with a saved set")
        set_id = prop.get("set_id")
        if not isinstance(set_id, str):
            raise EngineError(self.SET_CHANGED)
        s, file_hash = self._set_binding(set_id)
        if file_hash != prop.get("set_file_hash"):
            raise EngineError(self.SET_CHANGED)
        after = apply_ops(before, prop["ops"], source=prop.get("command", ""))
        if rulesets.comparable(after.rules) != rulesets.comparable(s.rules):
            raise EngineError(self.SET_CHANGED)
        if set_id != rulesets.EMPTY_ID and (
                prop.get("config_fingerprint") != s.config_fingerprint
                or rulesets.config_fingerprint(s.rules, self.config) != s.config_fingerprint):
            raise EngineError(self.SETTINGS_CHANGED)
        if self.sys.dry_run:
            return
        if self._table_state() is not True:
            raise EngineError("the firewall's rules are not loaded right now (or that could not be checked), "
                              "so nothing was changed")
        if self._routing_state() != "1":
            raise EngineError("routing is not switched on right now (or that could not be checked), "
                              "so nothing was changed")

    def _keep_checks(self) -> None:
        """After a switch went live: keep it only if the rules are loaded, routing is on and the DNS
        service is running. Raises otherwise (or when it can't tell), so the caller restores."""
        if self.sys.dry_run:
            return
        if self._table_state() is not True:
            raise EngineError("after the switch the firewall's rules were not loaded (or that could not be checked)")
        if self._routing_state() != "1":
            raise EngineError("after the switch routing was not on (or that could not be checked)")
        active = self.sys.run(["systemctl", "is-active", "dnsmasq"], check=False, mutating=False).strip()
        if active != "active":
            raise EngineError(f"after the switch the DNS service (dnsmasq) was not running "
                              f"(systemctl is-active: {active or 'no answer'})")

    def switch_to_set(self, set_id: str, shown_hash: str, set_hash: str, client: str) -> dict:
        """Replace the live allow rules with a saved set's, for the status page. `shown_hash` is the
        policy hash the page was built from, `set_hash` the file hash of the set it previewed
        ("builtin" for the built-in set). Returns the confirmed history entry; raises EngineError
        with a plain message, with the previous rules in force, on any refusal or failure."""
        # No lock is held here: propose, apply and discard take it themselves (flock is not re-entrant).
        with self._lock():
            self._reload_config()
        blocked = self.switch_blocked()
        if blocked:
            raise EngineError(f"{blocked} Nothing was changed.")
        if not all(isinstance(v, str) for v in (set_id, shown_hash, set_hash)):
            raise EngineError("the request was incomplete. Nothing was changed.")
        s, file_hash = self._set_binding(set_id)
        if file_hash != set_hash:
            raise EngineError(self.SET_CHANGED)
        if set_id != rulesets.EMPTY_ID and rulesets.config_fingerprint(s.rules, self.config) != s.config_fingerprint:
            raise EngineError(self.SETTINGS_CHANGED)
        if self.policy_hash() != shown_hash:
            raise EngineError(self.RULES_CHANGED)
        prop = self.propose([{"op": "replace_all", "rules": rulesets._rule_dicts(s.rules)}],
                            f"Switched to {s.name}", via="status page",
                            _extra={"kind": "switch", "set_id": s.id, "set_name": s.name,
                                    "set_file_hash": file_hash, "config_fingerprint": s.config_fingerprint})
        try:
            if prop["base_hash"] != shown_hash:
                raise EngineError(self.RULES_CHANGED)
            return self.apply(prop["id"], approved_by=f"status page from {clean_text(str(client), 40)}",
                              rollback=False, origin="page")
        except (EngineError, PolicyError) as e:
            # The page looks up this change's history entry, if any, to say truthfully whether
            # the previous rules are in force (`failed`, or refused before going live) or not.
            e.change_id = prop["id"]
            raise
        finally:
            try:
                self.discard(prop["id"])  # discards only a proposal still waiting: it never lingers
            except Exception:
                pass

    # ------------------------------------------------------------ apply
    def apply(self, proposal_id: str, approved_by: str, rollback: bool = True, origin: str = "human",
              side: str = "unknown") -> dict:
        """Apply a proposal a human approved. Raises EngineError with the old state restored on failure.
        origin="chat" marks a call made by the chat assistant's own tools. `side` is where the
        caller is connected from ("lan", "wan" or "unknown"); the lockout test uses it to decide
        which side must show a new login before the change is kept.
        origin="page" is a rule-set switch from the status page (`switch_to_set`): never a timer,
        kept only if the keep checks pass after it went live."""
        page = origin == "page"
        if page:
            rollback = False
        with self._lock():
            if origin == "chat":
                self._require_chat_permission()
            elif page:
                self._require_page_permission()
            self._recover_expired_locked()
            self._refuse_if_broken()
            self._refuse_if_reset_unfinished()
            try:  # a save or delete is never a change: say so before any "not switched on" message
                early_kind = self.store.load_proposal(proposal_id).get("kind", "change")
            except PolicyError:
                early_kind = "change"  # the normal load below reports it
            if early_kind in self.SET_KINDS:
                raise EngineError("this proposal saves or deletes a rule set; it never changes the live rules, "
                                  "so it is not applied like a change")
            if self._init_marker() is not None:
                raise EngineError("the first activation is still waiting for confirmation; finish `fw-agent init` first")
            if self._off_pending() and not self.sys.dry_run:
                raise EngineError("the firewall is being switched off and that has not finished; run `fw-agent off` "
                                  "to finish it (or `fw-agent init` to switch it on again)")
            if not self.is_activated() and not self.sys.dry_run:
                raise EngineError("the firewall is not switched on yet; run `fw-agent init` first")
            pend = self.pending_change()
            if pend:
                raise EngineError(f"change {pend['id']} is still waiting for confirmation; confirm it or let it roll back first")
            prop = self.store.load_proposal(proposal_id)
            kind = prop.get("kind", "change")
            if kind == "switch" and not page:
                raise EngineError("this proposal switches rule sets; only the status page applies it")
            if page and kind != "switch":
                raise EngineError("the status page can only switch to a saved rule set")
            if kind not in ("change", "switch"):
                raise EngineError("this proposal has a kind this version can't apply")
            if prop.get("applied") or prop.get("state", "waiting") != "waiting":
                raise EngineError("this proposal was already applied or discarded")
            created = _parse(prop.get("created_at"))
            if created and _now() - created > PROPOSAL_TTL:
                raise EngineError("this proposal is more than 24 hours old; propose it again")
            self._reload_config()
            self._refuse_if_paths_moved()
            self._refuse_if_admin_changed()
            self._preflight(need_lan_address=False)
            before = self.policy()
            if _policy_hash(before) != prop["base_hash"]:
                if page:
                    raise EngineError(self.RULES_CHANGED)
                raise EngineError("the rules changed since this was proposed; propose it again")
            if page:
                self._check_switch_locked(prop, before)
            after = apply_ops(before, prop["ops"], source=prop["command"])
            validate_policy(after, self.config)
            self._check_live_lan(before, after)
            self._check_compiles(after)
            if prop.get("enforced_hash") != self._enforced_hash(after):
                raise EngineError("config.yaml was edited since this was proposed, and that changes what the "
                                  "firewall would do. The approval text may no longer be accurate, so nothing "
                                  "was changed. Propose the change again.")

            # 1. Generate and check BOTH configs before touching anything live.
            nft_tmp, dns_tmp = self._prepare(after)

            # 2. Back up what is live now, and record the change before changing anything.
            change_id = prop["id"]
            try:
                self._backup(change_id, before)
                deadline = (_now() + timedelta(seconds=self.config.rollback_seconds)).replace(microsecond=0)
                entry = {
                    "id": change_id, "time": now_iso(), "summary": prop["summary"], "command": prop["command"],
                    "via": prop["via"], "approved_by": clean_text(approved_by, 60), "diff": prop["diff"],
                    "before": before.to_dict(), "after": after.to_dict(),
                    "status": "applying", "confirm_by": deadline.isoformat() if rollback else None,
                    "applied_origin": origin if origin in ("chat", "page") else "human",
                    "applied_side": side if side in ("lan", "wan") else "unknown",
                }
                if kind == "switch":  # which set, for the page and the Activity record
                    entry.update(kind="switch", set_id=prop.get("set_id"), set_name=prop.get("set_name"))
                self.store.append_history(entry)
                prop["applied"] = True
                prop["state"] = "applied"
                self.store.save_proposal(prop)
            except Exception:
                self._unstage(nft_tmp, dns_tmp)
                raise

            # 3. Go live. Any failure restores the previous state.
            try:
                narrows = _narrows(before, after)
                self._go_live(after, nft_tmp, dns_tmp, cut_connections=narrows)
                if not narrows:
                    self._retire_forward_sessions(before, after)
                self.store.save_policy(after)
                if page:
                    self._keep_checks()  # a failure takes the restore path below (failed / needs_repair)
            except Exception as e:
                restore_err = self._restore_locked(change_id, live=True)
                if restore_err:
                    self.store.update_history(change_id, status=NEEDS_REPAIR, error=str(e),
                                              rollback_error=restore_err, failed_at=now_iso())
                    raise EngineError(
                        f"applying failed ({e}) and putting the previous rules back live also failed "
                        f"({restore_err}). The files are restored; run `fw-agent repair`.") from e
                self.store.update_history(change_id, status="failed", error=str(e), failed_at=now_iso())
                raise EngineError(f"applying failed, so the previous rules were put back: {e}") from e

            status = "pending_confirm" if rollback else "confirmed"
            self.store.update_history(change_id, status=status, **({} if rollback else {"confirmed_at": now_iso()}))
            entry["status"] = status
        if rollback:
            self._start_watchdog(change_id)
        return entry

    def _staging(self) -> tuple[Path, Path]:
        """Where configs are staged for checking. Never inside dnsmasq's config folder with a
        name dnsmasq would read: a leftover there would stop dnsmasq from starting."""
        nft_path = Path(self.config.nft_path)
        return nft_path.with_name(nft_path.name + ".new"), nft_path.with_name(".dnsmasq-staged.conf")

    @staticmethod
    def _unstage(*paths: Path) -> None:
        for p in paths:
            Path(p).unlink(missing_ok=True)

    def _check(self, cmd: list[str]) -> None:
        """Run a read-only validity check. In a dry run a check that can't run here is noted, not fatal."""
        try:
            self.sys.run(cmd, mutating=False)
        except EngineError as e:
            if self.sys.dry_run and ("command not found" in str(e) or "not permitted" in str(e)):
                self.notes.append(f"could not run `{cmd[0]}` here, so this check was skipped: {e}")
                return
            raise

    def _prepare(self, policy: Policy) -> tuple[Path, Path]:
        """Write both configs to staging files and check them. Changes nothing live."""
        validate_policy(policy, self.config)
        nft_path, dns_path = Path(self.config.nft_path), Path(self.config.dnsmasq_path)
        nft_path.parent.mkdir(parents=True, exist_ok=True)
        dns_path.parent.mkdir(parents=True, exist_ok=True)
        nft_tmp, dns_tmp = self._staging()
        try:
            nft_tmp.write_text(compile_nft(policy, self.config))
            dns_tmp.write_text(compile_dnsmasq(policy, self.config))
            self._check(["nft", "-c", "-f", str(nft_tmp)])
            self._check(["dnsmasq", "--test", f"--conf-file={dns_tmp}"])
        except Exception:
            self._unstage(nft_tmp, dns_tmp)
            raise
        return nft_tmp, dns_tmp

    def _go_live(self, policy: Policy, nft_tmp: Path, dns_tmp: Path, cut_connections: bool) -> None:
        dns_path = Path(self.config.dnsmasq_path)
        try:
            keep = domain_set_names(policy)
            learned = {k: v for k, v in self._learned_elements().items() if k in keep}
            self.sys.run(["nft", "-f", str(nft_tmp)])  # atomic replace of our table
            self._forwarding(True)  # route only once the rules are in place
            atomic_write(Path(self.config.nft_path), nft_tmp.read_text())
            self._restore_elements(learned)
            atomic_write(dns_path, dns_tmp.read_text())
            # The staged file was checked on its own; now check it together with the other
            # dnsmasq settings on this machine, the way the dnsmasq service reads them.
            self._check(["dnsmasq", "--test", f"--conf-dir={dns_path.parent},{DNSMASQ_SKIP}"])
            self.sys.run(["systemctl", "restart", "dnsmasq"])
            if cut_connections:
                self._cut_connections()
        finally:
            self._unstage(nft_tmp, dns_tmp)

    def _retire_forward_sessions(self, before: Policy, after: Policy) -> None:
        """Forget stale NAT decisions for just the changed forwards; other ports stay connected."""
        for (proto, port), old_target, _ in forward_changes(before, after):
            if old_target is None:
                continue
            try:
                self.sys.run(["conntrack", "-D", "-f", "ipv4", "-p", proto, "--orig-port-dst", str(port),
                              "--dst-nat", old_target.ip, "--reply-port-src", str(old_target.destination_port)])
            except EngineError as exc:
                # conntrack returns 1 even when deletion succeeds with zero matching sessions.
                if not str(exc).endswith(": 0 flow entries have been deleted."):
                    raise

    def _cut_connections(self) -> None:
        """Forget tracked connections, so traffic that is no longer allowed stops now instead of
        when the connection ends. Connections that are still allowed carry on."""
        self.sys.run(["conntrack", "-F"])  # a failure here means revoked access may still be open

    def _backup(self, change_id: str, policy: Policy) -> None:
        backup = self.store.dir / "backups" / change_id
        backup.mkdir(parents=True, exist_ok=True)
        for src, name in ((self.config.nft_path, "fwagent.nft"), (self.config.dnsmasq_path, "dnsmasq.conf")):
            if Path(src).exists():
                atomic_write(backup / name, Path(src).read_text())
            else:
                (backup / name).unlink(missing_ok=True)
        atomic_write(backup / "paths.json", json.dumps({"nft": str(self.config.nft_path), "dnsmasq": str(self.config.dnsmasq_path)}))
        atomic_write(backup / "policy.json", json.dumps(policy.to_dict(), indent=2))

    def _restore_locked(self, change_id: str, live: bool) -> str | None:
        """Put back the files and policy from before `change_id`; reload live services if `live`.
        Returns an error string if a live step failed (files are restored regardless)."""
        self._unstage(*self._staging())
        backup = self.store.dir / "backups" / change_id
        before = Policy.from_dict(json.loads((backup / "policy.json").read_text()))
        try:  # restore to the files this change actually replaced, even if config.yaml was edited since
            paths = json.loads((backup / "paths.json").read_text())
            self.config.nft_path, self.config.dnsmasq_path = Path(paths["nft"]), Path(paths["dnsmasq"])
        except (OSError, ValueError, KeyError, TypeError):
            pass
        for dst, name in ((self.config.nft_path, "fwagent.nft"), (self.config.dnsmasq_path, "dnsmasq.conf")):
            src = backup / name
            if src.exists():
                atomic_write(Path(dst), src.read_text())
            else:
                Path(dst).unlink(missing_ok=True)
        self.store.save_policy(before)
        if not live:
            return None
        errors = []
        try:
            if Path(self.config.nft_path).exists():
                keep = domain_set_names(before)
                learned = {k: v for k, v in self._learned_elements().items() if k in keep}
                self.sys.run(["nft", "-f", str(self.config.nft_path)])
                self._restore_elements(learned)
            else:  # there was no firewall before this (first activation): routing off, then rules off
                self._forwarding(False)
                self._remove_table()
        except EngineError as e:
            errors.append(str(e))
        try:
            if Path(self.config.dnsmasq_path).exists():
                self.sys.run(["systemctl", "restart", "dnsmasq"])
            else:
                self.sys.run(["systemctl", "stop", "dnsmasq"], check=False)
        except EngineError as e:
            errors.append(str(e))
        try:
            self._cut_connections()
        except EngineError as e:
            errors.append(f"connections opened under the undone rules may still be open: {e}")
        return "; ".join(errors) or None

    def _learned_elements(self) -> dict[str, list[str]]:
        """IPs already learned from DNS, keyed by set name."""
        try:
            raw = self.sys.run(["nft", "-j", "list", "table", "inet", TABLE], check=False, mutating=False)
            data = json.loads(raw) if raw.strip() else {}
        except (json.JSONDecodeError, EngineError):
            return {}
        out: dict[str, list[str]] = {}
        for item in data.get("nftables", []):
            s = item.get("set")
            if not s or not re.search(r"_v[46]$", s.get("name", "")):
                continue
            vals = []
            for e in s.get("elem", []):
                v = e.get("elem", {}).get("val") if isinstance(e, dict) else e
                if isinstance(v, str) and re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", v):
                    vals.append(v)
            if vals:
                out[s["name"]] = vals
        return out

    def _restore_elements(self, learned: dict[str, list[str]]) -> None:
        for name, vals in learned.items():
            for i in range(0, len(vals), 500):
                chunk = ", ".join(vals[i:i + 500])
                self.sys.run(["nft", "add", "element", "inet", TABLE, name, "{ " + chunk + " }"], check=False)

    def _start_watchdog(self, change_id: str, nonce: str = "") -> None:
        if self.sys.dry_run:
            return
        cmd = [sys.executable, "-m", "fwagent.cli", "--config", str(self._config_path()),
               "--state-dir", str(self.store.dir),  # bound to the store that recorded the change
               "_watchdog", change_id, str(self.config.rollback_seconds)]
        if nonce:
            cmd.append(nonce)
        # systemd-run puts the timer in its own unit, so it survives the SSH session or the
        # status-page service ending. Fall back to a detached child process.
        unit = ["systemd-run", "--quiet", "--collect", f"--unit=fwagent-watchdog-{change_id}-{secrets.token_hex(3)}",
                "--setenv=PYTHONPATH=" + os.environ.get("PYTHONPATH", "")]
        try:
            if subprocess.run(unit + cmd, capture_output=True, timeout=10).returncode == 0:
                return
        except (OSError, subprocess.TimeoutExpired):
            pass
        subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _config_path(self) -> Path:
        from .config import DEFAULT_CONFIG_PATH
        return self.config_path or DEFAULT_CONFIG_PATH

    # ------------------------------------------------------------ confirm / rollback / recovery
    def confirm(self, change_id: str, origin: str = "human", lockout_test: bool = False) -> str:
        """Keep an applied change. Returns "kept", or "already kept" if it was kept before.

        Without `lockout_test` this records a person's typed answer (the interactive prompt).
        With it (`fw-agent confirm`, the way an agent keeps a change) the change is kept only if
        admin access demonstrably still works: the rules are loaded, the SSH server is listening,
        and the firewall has accepted a brand-new SSH login since the change went live, on the
        side the change was made from. This is there to catch mistakes, not a cheating agent:
        the count shows that someone got in through the new rules, not who."""
        with self._lock():
            if origin == "chat":
                self._require_chat_permission()
            self._recover_expired_locked()
            entry = self._entry(change_id)
            if not entry:
                raise EngineError(f"no change {change_id}")
            if entry["status"] == "confirmed":
                return "already kept"
            if entry["status"] != "pending_confirm":
                raise EngineError(f"too late: this change is {entry['status'].replace('_', ' ')}")
            if not lockout_test:
                self.store.update_history(change_id, status="confirmed", confirmed_at=now_iso())
                return "kept"

            if entry.get("applied_origin") == "chat":
                self._require_chat_permission()  # revoking chat_can_apply stops an agent's change being kept
            side = entry.get("applied_side")
            if side not in ("lan", "wan"):
                # Not known where the change was made from: test the side admin work normally uses.
                side = "wan" if (self._confirmed_admin() or {}).get("wan_sources") is not None else "lan"
            where = side.upper()

            problem = self._lockout_problem(side)
            if problem:
                self._rollback_locked(change_id, reason=f"lockout test failed: {problem}", live=True)
                if (self._entry(change_id) or {}).get("status") == NEEDS_REPAIR:
                    raise EngineError(f"the lockout test failed ({problem}), and undoing the change hit a problem "
                                      "too. The files are restored; run `fw-agent repair`.")
                raise EngineError(f"the change was undone, because the lockout test failed: {problem}")

            logins = self._new_ssh_logins()
            if logins is None or logins[side] < 1:
                raise EngineError(
                    f"No new SSH login has come in through the {where} port since this change was applied, so "
                    "there is no proof yet that admin access still works. Log in to the gateway again from "
                    f"that side and run \"fw-agent confirm {change_id}\". Until then the change stays "
                    "unconfirmed and undoes itself at its deadline.")

            deadline = _parse((self._entry(change_id) or {}).get("confirm_by"))  # re-read: the checks take time
            if deadline is not None and _now() > deadline:
                self._rollback_locked(change_id, reason="not confirmed in time", live=True)
                if (self._entry(change_id) or {}).get("status") == NEEDS_REPAIR:
                    raise EngineError("too late: this change was not confirmed in time, and undoing it hit a "
                                      "problem. The files are restored; run `fw-agent repair`.")
                raise EngineError("too late: this change was not confirmed in time and has been undone")
            self.store.update_history(change_id, status="confirmed", confirmed_at=now_iso(),
                                      kept_by="lockout test", confirmed_side=side, new_logins=logins[side])
            return "kept"

    def _lockout_problem(self, side: str) -> str | None:
        """Why admin access is certainly broken right now, or None. (Not finding a problem is not
        yet proof that it works: `confirm` also needs a new login to have come through.)"""
        if self.sys.dry_run:
            return None
        if self._table_state() is not True:
            return "the firewall rules are not loaded, or could not be checked"
        try:
            listening = self.sys.run(["ss", "-H", "-ltnp"], check=True, mutating=False)
        except EngineError:
            listening = ""
        if not listening.strip():
            return "could not check which ports are listening"
        # The ports and network ports in force (recorded at init), not whatever config.yaml says now.
        was = self._confirmed_admin() or self._admin_settings()
        device = was.get("wan_if") if side == "wan" else was.get("lan_if")
        lan_ip = str(ipaddress.ip_interface(was.get("lan_address") or self.config.lan_address).ip)
        # Address families that side can use: the LAN is IPv4; the WAN side whatever wan_sources lists.
        families = {4} if side == "lan" else {ipaddress.ip_network(n).version for n in was.get("wan_sources") or []} or {4}
        if side == "wan":
            # ...and only those the WAN port really has an address in (if that can be read).
            have = {ipaddress.ip_address(a).version for a in self._addresses(str(device)) or []}
            families = (families & have) or families
        for port in sorted(set(was.get("admin_tcp_ports") or self.config.admin_tcp_ports)):
            for line in listening.splitlines():
                fields = line.split()
                if len(fields) < 4 or not fields[3].endswith(f":{port}") or '"sshd"' not in line:
                    continue
                addr, _, tied_to = fields[3].rsplit(":", 1)[0].partition("%")
                if addr.startswith("127.") or addr == "[::1]":
                    continue  # only reachable from the gateway itself
                if tied_to and tied_to != device:
                    continue  # tied to another network port
                if side == "wan" and addr == lan_ip:
                    continue  # listening on the LAN address only: no use to the WAN side
                serves = {4, 6} if addr == "*" else {6} if addr.startswith("[") else {4}
                if not serves & families:
                    continue  # wrong address family: nobody allowed on that side could reach it
                break
            else:
                return f"the SSH server is not listening on admin port {port}"
        return None

    def rollback(self, change_id: str, reason: str) -> None:
        with self._lock():
            entry = self._entry(change_id)
            if not entry or entry["status"] not in OPEN_STATES:
                raise EngineError("only a change waiting for confirmation can be rolled back; use undo instead")
            self._rollback_locked(change_id, reason, live=True)

    def _rollback_locked(self, change_id: str, reason: str, live: bool) -> None:
        err = self._restore_locked(change_id, live=live)
        fields = {"status": "rolled_back", "rolled_back_at": now_iso(), "rollback_reason": reason}
        if err:  # files are restored, but the running firewall/DNS may still be the new version
            fields.update(status=NEEDS_REPAIR, rollback_error=err)
        self.store.update_history(change_id, **fields)

    def repair(self) -> list[str]:
        """Re-apply the current (restored) policy live after a failed rollback or restore."""
        with self._lock():
            bad = self.needs_repair()
            if not bad:
                return []  # nothing to repair: never touch live state
            if not self.is_activated() and not self.sys.dry_run:
                # The gateway was switched off: there is no running firewall to bring in line.
                # The saved rules were already put back when the failure happened, so settle the
                # record and stay off. `fw-agent init` then switches on with those saved rules.
                self._forwarding(False)
                self._remove_table()
                for e in bad:
                    self.store.update_history(e["id"], status="repaired", repaired_at=now_iso(),
                                              repaired_by="repair while switched off")
                return [e["id"] for e in bad]
            self._reload_config()
            self._refuse_if_paths_moved(rebuilding=True)
            self._refuse_if_admin_changed(repairing=True)
            self._preflight(need_lan_address=False)
            nft_tmp, dns_tmp = self._prepare(self.policy())
            self._go_live(self.policy(), nft_tmp, dns_tmp, cut_connections=True)
            for e in bad:
                self.store.update_history(e["id"], status="repaired", repaired_at=now_iso())
            return [e["id"] for e in bad]

    def watchdog(self, change_id: str, seconds: int) -> None:
        time.sleep(seconds)
        with self._lock():
            entry = self._entry(change_id)
            if entry and entry["status"] in OPEN_STATES:
                self._rollback_locked(change_id, "not confirmed in time", live=True)

    def recover_expired(self) -> list[str]:
        """Undo unconfirmed changes past their deadline (in case the watchdog died), and reload
        the rules if something else removed them."""
        with self._lock():
            done = self._recover_expired_locked()
            if self._off_pending():
                # A switch-off that was cut short or could not finish: complete it. Never reload.
                # If it still can't finish, the marker stays and the next pass tries again.
                try:
                    self._finish_off_locked()
                except (EngineError, OSError):
                    pass
                return done
            try:
                self._adopt_paths_locked()
            except OSError:
                pass
            if self._reload_if_missing_locked():
                done.append("reloaded")
            return done

    def _recover_expired_locked(self) -> list[str]:
        done = []
        grace = timedelta(seconds=5)
        for e in self.store.history():
            if e.get("status") not in OPEN_STATES:
                continue
            deadline = _parse(e.get("confirm_by"))
            if e["status"] == "applying" or (deadline and _now() > deadline + grace):
                self._rollback_locked(e["id"], "not confirmed in time (recovered)", live=True)
                done.append(e["id"])
        marker = self._init_marker()
        if marker is not None:
            started = _parse(marker.get("at"))
            if started is None or _now() > started + timedelta(seconds=self.config.rollback_seconds) + grace:
                if self._deactivate_initial_locked(marker) is None:
                    done.append("init")
        return done

    def _reload_if_missing_locked(self) -> bool:
        """If the firewall is switched on and nothing is waiting to be undone or repaired, make
        sure its table is loaded and routing is on (e.g. after another service flushed all rules,
        or after a boot whose clean-up failed and has since been completed)."""
        if self.sys.dry_run or not self.is_activated() or self._init_marker() is not None:
            return False
        nft_path = self._active_nft_path()
        if self.pending_change() or self.needs_repair() or not nft_path.exists():
            return False
        changed = False
        try:
            state = self._table_state()
            if state is None:
                # The check failed, so it is unknown whether the rules are loaded. Do nothing at
                # all, least of all switch routing on; the next pass tries again.
                return False
            if state is False:  # verified missing
                self.sys.run(["nft", "-f", str(nft_path)])
                changed = True
            if self.sys.run(["sysctl", "-n", "net.ipv4.ip_forward"], check=False, mutating=False).strip() == "0":
                self._forwarding(True)
                changed = True
            # confirm_initial enables dnsmasq right after its state change; if the gateway lost
            # power in between, finish that here.
            if self.sys.run(["systemctl", "is-enabled", "dnsmasq"], check=False, mutating=False).strip() == "disabled":
                self.sys.run(["systemctl", "enable", "--now", "dnsmasq"], check=False)
        except EngineError:
            return False
        return changed

    def boot_recover(self, load: bool | None = None) -> list[str]:
        """Run at boot, before dnsmasq starts: drop anything that was never confirmed, then load
        the confirmed rules file and switch routing on.

        If the clean-up cannot finish, it is unknown whether the files on disk are the confirmed
        ones. The rules are then still loaded (they are default-deny and protect this machine),
        but routing stays OFF and an error is raised: nothing unconfirmed gets to carry traffic."""
        done: list[str] = []
        problems: list[str] = []
        with self._lock():
            try:
                self._unstage(*self._staging())
            except OSError as e:
                problems.append(str(e))
            for e in self.store.history():
                if e.get("status") not in OPEN_STATES:
                    continue
                try:
                    self._rollback_locked(e["id"], "gateway restarted before the change was confirmed", live=False)
                    done.append(e["id"])
                except Exception as err:
                    problems.append(f"could not undo change {e['id']}: {err}")
            try:
                marker = self._init_marker()
                if marker is not None:
                    # Unconfirmed `init`: put back the files from before it (dnsmasq has not
                    # started yet, so it will read the restored config).
                    self._restore_locked("init", live=False)
                    if marker.get("kind") != "reload":
                        # an undone FIRST activation is never left marked as switched on
                        (self.store.dir / "init-confirmed").unlink(missing_ok=True)
                    (self.store.dir / "init-pending").unlink(missing_ok=True)
                    fsync_dir(self.store.dir)
                    done.append("init")
            except Exception as err:
                problems.append(f"could not undo the unconfirmed activation: {err}")
            if self._off_pending():
                # `fw-agent off` was recorded but did not finish (or was cut short before the
                # gateway was marked off). The switch-off wins: finish it, load nothing, route nothing.
                load = False
                try:
                    self._finish_off_locked()
                except Exception as err:
                    problems.append(f"could not finish switching the firewall off ({err}); it stays off, "
                                    "and `fw-agent off` finishes the job")
            if load is None:
                load = self.is_activated()
            nft_path = self._active_nft_path()
            if load and not nft_path.exists():
                problems.append(f"the firewall is marked as switched on but its rules file "
                                f"{nft_path} is missing; run `fw-agent init` to rebuild it")
            if load and nft_path.exists():
                # If this fails it raises, and needs_repair entries stay as they are.
                self.sys.run(["nft", "-f", str(nft_path)])
                if not problems:
                    self._forwarding(True)
                    self._restore_saved_elements()
                    # Files were restored when the failure happened; the load above (and dnsmasq
                    # starting after us) brought the running state back in line.
                    for e in self.needs_repair():
                        self.store.update_history(e["id"], status="repaired", repaired_at=now_iso(), repaired_by="boot")
                        done.append(e["id"])
        if problems:
            raise EngineError("boot clean-up could not finish, so routing was left OFF (any rules on disk were "
                              "loaded to protect this machine). Fix the problem, then run `fw-agent status`, which finishes the clean-up and switches routing back on: "
                              + "; ".join(problems))
        return done

    # ------------------------------------------------------------ switching on and off
    def activate_initial(self) -> tuple[str, str]:
        """`fw-agent init`. Returns (kind, nonce): kind is "first" for a first activation or
        "reload" when the firewall was already on (its boot marker is kept). Either way the
        result must be confirmed, or it is undone. All checks run under the lock before any
        marker or live state changes."""
        with self._lock():
            self._refuse_if_broken()
            self._refuse_if_reset_unfinished()
            if self.pending_change():
                raise EngineError("a change is waiting for confirmation; finish that first")
            if self._init_marker() is not None:
                raise EngineError("an activation is already waiting for confirmation")
            self._reload_config()
            self._refuse_if_paths_moved(rebuilding=True)  # a reload keeps the files where they are
            self._preflight(need_lan_address=True)
            policy = self.policy()
            self._check_compiles(policy)
            nft_tmp, dns_tmp = self._prepare(policy)
            nonce = secrets.token_hex(8)
            try:
                if self._off_pending():
                    # Switching on after an unfinished `fw-agent off`: settle that switch-off's
                    # record first (routing off, gateway marked off), so this is a first
                    # activation and undoing it can never leave a stale `init-confirmed` behind.
                    self._forwarding(False)
                    (self.store.dir / "init-confirmed").unlink(missing_ok=True)
                    fsync_dir(self.store.dir)
                kind = "reload" if self.is_activated() else "first"
                # The marker carries the admin settings these rules were compiled with. Confirming
                # promotes the whole marker in one step, so the record of what is in force can
                # never be separated from the confirmation.
                marker = {"at": now_iso(), "nonce": nonce, "kind": kind, "admin": self._admin_settings()}
                self._backup("init", policy)
                if kind == "first":
                    self._record_paths()  # where this firewall's files live from now on
                # Record the attempt (fsynced) BEFORE the first live step. If this process dies
                # or the gateway restarts from here on, recovery knows there is something to undo.
                atomic_write(self.store.dir / "init-pending", json.dumps(marker))
                (self.store.dir / "off-pending").unlink(missing_ok=True)  # switching on supersedes it
            except Exception:
                self._unstage(nft_tmp, dns_tmp)
                raise
            try:
                self._go_live(policy, nft_tmp, dns_tmp, cut_connections=True)
            except Exception as e:
                err = self._deactivate_initial_locked(marker)  # keeps the marker if undoing failed
                raise EngineError(f"switching on failed and was undone: {e}"
                                  + (f" (undoing hit a problem and will be retried: {err})" if err else "")) from e
            return kind, nonce

    def confirm_initial(self, nonce: str | None = None) -> bool:
        """Keep the activation. False if it was already undone, or if `nonce` belongs to a
        different attempt (an old prompt must not confirm a newer activation).

        The state change is ONE atomic, durable step, so a power loss can never leave both
        markers behind: init-pending is renamed to init-confirmed (for a reload it replaces the
        existing one, which is never removed). The marker carries the admin settings the rules
        were compiled with, so they become "in force" in that same step."""
        with self._lock():
            marker = self._init_marker()
            if marker is None or (nonce is not None and marker.get("nonce") != nonce):
                return False
            pending = self.store.dir / "init-pending"
            os.replace(pending, self.store.dir / "init-confirmed")
            fsync_dir(self.store.dir)
            self.sys.run(["systemctl", "enable", "dnsmasq"], check=False)
            return True

    def deactivate_initial(self, nonce: str | None = None) -> bool:
        """Undo an unconfirmed activation. Does nothing if none is pending, or if `nonce`
        belongs to an earlier attempt."""
        with self._lock():
            marker = self._init_marker()
            if marker is None or (nonce is not None and marker.get("nonce") != nonce):
                return False
            err = self._deactivate_initial_locked(marker)
            if err:
                raise EngineError(f"undoing the activation hit a problem and will be retried: {err}")
            return True

    def _deactivate_initial_locked(self, marker: dict) -> str | None:
        """Undo an unconfirmed activation. The marker is removed only once this has fully worked,
        so a failed attempt is retried by the next recovery pass or at boot.
        Order matters: routing is stopped (and seen to stop) before any rules are removed."""
        try:
            if marker.get("kind") != "reload":
                self._forwarding(False)
            err = self._restore_locked("init", live=True)
            if err:
                return err
            if marker.get("kind") != "reload":
                self._remove_table()
        except Exception as e:
            return str(e)
        (self.store.dir / "init-pending").unlink(missing_ok=True)
        return None

    def switch_off(self) -> None:
        """`fw-agent off`: stop routing, then remove the rules. The LAN loses internet access;
        the gateway is then an ordinary, unfiltered machine again.

        1. Routing is stopped and verified. If that fails, nothing changes and the firewall stays on.
        2. The decision is recorded (`off-pending`, fsynced). From then on the gateway counts as
           off, whatever else is on disk: it won't route, at boot or through recovery.
        3. The rules are removed and that is verified. If it fails or can't be checked, `off-pending`
           stays, status reports the unfinished switch-off, and `fw-agent off`, the recovery loop
           or the next boot finishes it."""
        with self._lock():
            self._switch_off_locked()

    def _switch_off_locked(self, again: str = "fw-agent off") -> None:
        """The switch-off itself; see `switch_off`. Safe to repeat on a gateway that is already
        off. `again` is the command the person is told to run if it cannot finish."""
        if self.pending_change() or self._init_marker() is not None:
            raise EngineError("a change is waiting for confirmation; finish that first")
        try:
            self._forwarding(False)
        except EngineError as e:
            raise EngineError(f"could not stop routing, so the firewall was left ON: {e}") from e
        atomic_write(self.store.dir / "off-pending", now_iso())
        try:
            self._finish_off_locked(routing_stopped=True)
        except EngineError as e:
            raise EngineError(f"routing is stopped, but the switch-off is NOT finished: {e}. "
                              "This machine may still be filtering its own incoming traffic. "
                              f"Run `{again}` again.") from e

    def _finish_off_locked(self, routing_stopped: bool = False) -> None:
        """Carry a recorded switch-off through to the end. Safe to repeat: `off-pending` is
        removed only after everything else has worked, so any failure leaves it for the next try.
        Order matters: routing off (verified), gateway marked off, rules removed (verified)."""
        if not routing_stopped:
            self._forwarding(False)
        (self.store.dir / "init-confirmed").unlink(missing_ok=True)
        fsync_dir(self.store.dir)
        self._remove_table()
        try:
            self._cut_connections()
        except EngineError:
            pass  # nothing is routed any more, so leftover entries can't carry traffic
        (self.store.dir / "off-pending").unlink(missing_ok=True)
        fsync_dir(self.store.dir)

    def off_unfinished(self) -> bool:
        """True while a recorded switch-off has not been carried through. Reading this never
        changes anything: only `_finish_off_locked` (under the lock) clears the marker."""
        return self._off_pending()

    # ------------------------------------------------------------ reset
    def reset(self) -> None:
        """`fw-agent reset`: switch off, then delete everything this program has recorded, so the
        gateway is as a new install leaves it. Only a person at the command line starts this.

        1. Refuse while a change or a switch-on waits for its answer, and refuse a records folder
           that also holds something the reset promises to keep. Nothing has happened yet.
        2. The ordinary switch-off: routing stopped and verified, the gateway marked off, the
           rules removed and verified. If that fails, nothing is deleted.
        3. The reset is recorded (`reset-pending`, fsynced), with the locations of the generated
           files, before anything is deleted. While it exists `init` and `apply` refuse, so a
           half-deleted set of rules can never be switched on. Only running this again clears it:
           the recovery loop and boot leave it alone.
        4. The deletions, settings first. The DNS and DHCP service is stopped, set not to start
           at boot, and seen to be so, before its settings file goes: without that file it would
           start with defaults that answer on every network port.
        5. The marker is removed.

        The lock is held throughout, so the status page, the hourly upkeep and a connected
        assistant cannot write records in the middle. `config.yaml`, the status page's
        certificate and the lease list are not touched."""
        with self._lock():
            if self.pending_change() or self._init_marker() is not None:
                raise EngineError("a change is waiting for confirmation; finish that first")
            self._refuse_if_reset_would_delete_kept_files()
            paths = self._reset_paths()
            self._switch_off_locked(again="fw-agent reset")
            try:
                atomic_write(self.store.dir / RESET_PENDING, json.dumps(
                    {"at": now_iso(), "nft": str(paths["nft"]), "dnsmasq": str(paths["dnsmasq"])}))
                self._finish_reset_locked(paths)
            except OSError as e:
                where = f" {e.filename}" if e.filename else ""
                raise EngineError(f"the reset could not finish{where}: {e.strerror or e}. The firewall is off. "
                                  "Run `fw-agent reset` again to finish.") from e

    def reset_unfinished(self) -> bool:
        """True while a recorded reset has not been carried through. Reading this changes nothing."""
        return (self.store.dir / RESET_PENDING).exists()

    def _refuse_if_reset_unfinished(self) -> None:
        if self.reset_unfinished():
            raise EngineError("a reset of this gateway was not finished; run `fw-agent reset` again to finish it")

    def _refuse_if_reset_would_delete_kept_files(self) -> None:
        """The reset empties the records folder. Refuse if settings someone pointed there (an
        unusual `paths:` section) would go with it."""
        state = self.store.dir
        kept = [self.config.tls_cert_path, self.config.tls_key_path, self.lease_file, self.config.sets_dir]
        if self.config_path:
            kept += [self.config_path, Path(self.config_path).with_name("env")]
        for path in kept:
            # As written and as it resolves: a link inside the folder leads out of it, and
            # deleting the link would lose the file's address just the same.
            written = Path(os.path.abspath(path)).parents
            if Path(os.path.abspath(state)) in written or state.resolve() in Path(path).resolve().parents:
                raise EngineError(f"{path} is inside the records folder {state}, which a reset empties. "
                                  "Nothing was changed. Move it elsewhere (see `paths:` in config.yaml) first.")
        strangers = sorted(e.name for e in state.iterdir() if not self._ours(e.name))
        if strangers:
            raise EngineError(f"the records folder {state} holds things this program did not put there "
                              f"({', '.join(strangers)}), and a reset empties the folder. Nothing was changed. "
                              "Move them elsewhere, or give this program a folder of its own "
                              "(`paths: state_dir` in config.yaml), first.")

    def _ours(self, name: str) -> bool:
        """Is this entry of the records folder one of this program's own? A dry run also keeps
        its generated files and its copy of the DNS log there."""
        own = set(RECORDS)
        state = self.store.dir
        nft = Path(self.config.nft_path)
        for path in (nft, nft.with_name(nft.name + ".new"), nft.with_name(".dnsmasq-staged.conf"),
                     self.config.dnsmasq_path, self.dns_log):
            try:
                own.add(Path(os.path.abspath(path)).relative_to(os.path.abspath(state)).parts[0])
            except (ValueError, IndexError):
                pass  # the usual case: it lives somewhere else
        log = Path(self.dns_log).name
        return (name in own or name.startswith(log + ".") and log in own
                or any(name.startswith(f".{known}.tmp") for known in own))  # a write that was cut off

    def _reset_paths(self) -> dict[str, Path]:
        """Where the generated files are: as an unfinished reset recorded them, else as recorded
        at switch-on, else where config.yaml says."""
        try:
            raw = json.loads((self.store.dir / RESET_PENDING).read_text())
            return {"nft": Path(raw["nft"]), "dnsmasq": Path(raw["dnsmasq"])}
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return self._confirmed_paths() or {"nft": Path(self.config.nft_path), "dnsmasq": Path(self.config.dnsmasq_path)}

    def _dns_service_problem(self) -> str | None:
        """Why the DNS and DHCP service cannot be counted as off, or None when it is stopped and
        will not start at boot. No answer is a problem too. A dry run asks nothing."""
        if self.sys.dry_run:
            return None
        ask = lambda what: self.sys.run(["systemctl", what, "dnsmasq"], check=False, mutating=False).strip()  # noqa: E731
        active, enabled = ask("is-active"), ask("is-enabled")
        if active not in ("inactive", "failed"):
            return f"it is still running, or that could not be checked (systemctl is-active: {active or 'no answer'})"
        if enabled not in ("disabled", "masked", "not-found"):
            return (f"it is still set to start at boot, or that could not be checked (systemctl is-enabled: "
                    f"{enabled or 'no answer'}). If it cannot be disabled, run `systemctl mask dnsmasq`, run the reset "
                    "again, and run `systemctl unmask dnsmasq` before `fw-agent init`")
        return None

    def _finish_reset_locked(self, paths: dict[str, Path]) -> None:
        """The deletions of a recorded reset. Safe to repeat: the marker goes last."""
        state = self.store.dir
        (state / "policy.json").unlink(missing_ok=True)  # the settings first
        fsync_dir(state)
        self.sys.run(["systemctl", "disable", "--now", "dnsmasq"], check=False)
        problem = self._dns_service_problem()
        if problem:
            raise EngineError(f"the DNS and DHCP service could not be switched off: {problem}. Its settings were "
                              "left in place. The firewall is off. Run `fw-agent reset` again to finish.")
        nft = paths["nft"]
        for f in (nft, paths["dnsmasq"], nft.with_name(nft.name + ".new"), nft.with_name(".dnsmasq-staged.conf")):
            f.unlink(missing_ok=True)
        # The two folders themselves stay (running programs write into them), as does the lock.
        for folder in (state / "proposals", state / "backups"):
            if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
                folder.unlink()  # a link is removed, never followed: what it points at is not ours
            folder.mkdir(exist_ok=True)
            for entry in folder.iterdir():
                _delete(entry)
        for entry in state.iterdir():
            if entry.name in (".lock", RESET_PENDING):
                continue
            if entry.name in ("proposals", "backups") and not entry.is_symlink():
                continue
            _delete(entry)
        (state / "proposals").mkdir(exist_ok=True)
        (state / "backups").mkdir(exist_ok=True)
        log = Path(self.dns_log)
        if not (self.sys.dry_run and log == Engine.dns_log):  # a dry run never touches the real log
            if log.exists():
                os.truncate(log, 0)  # in place: its owner and permissions stay
            if log.parent.is_dir():
                for old in log.parent.glob(log.name + ".*"):
                    old.unlink(missing_ok=True)
        (state / RESET_PENDING).unlink(missing_ok=True)
        fsync_dir(state)

    # ------------------------------------------------------------ learned addresses
    def refresh_sets(self) -> int:
        """Hourly job. nftables does not extend an address's 24 h lifetime when dnsmasq adds it
        again, so addresses that were answered recently are re-added here to restart their clock.
        Also saves the learned addresses (restored at boot) and prunes old files."""
        with self._lock():
            if not self.is_activated() or self._init_marker() is not None:
                return 0
            learned = self._learned_elements()
            recent = self._recent_answers(self.dns_log, REFRESH_WINDOW)
            owners: dict[str, list[str]] = {}  # set name -> that rule's domains
            for r in self.policy().rules:
                if r.enabled and r.all_domains():
                    for fam in ("_v4", "_v6"):
                        owners[domain_set_base(r) + fam] = r.all_domains()
            lines, count = [], 0
            for name, vals in learned.items():
                doms = owners.get(name)
                if not doms:
                    continue
                # Only addresses answered for one of THIS rule's domains within the window.
                fresh = [v for v in vals
                         if any(q == d or q.endswith("." + d) for q in recent.get(v, ()) for d in doms)]
                if not fresh:
                    continue
                for i in range(0, len(fresh), 500):
                    chunk = ", ".join(fresh[i:i + 500])
                    lines.append(f"delete element inet {TABLE} {name} {{ {chunk} }}")
                    lines.append(f"add element inet {TABLE} {name} {{ {chunk} }}")
                count += len(fresh)
            if lines:
                self.sys.run(["nft", "-f", "-"], input="\n".join(lines) + "\n", check=False)
            atomic_write(self.store.dir / "learned.json", json.dumps({"saved_at": now_iso(), "sets": learned}))
            self.store.prune()
            return count

    @staticmethod
    def _recent_answers(log_path: Path, window: timedelta, now: datetime | None = None) -> dict[str, set[str]]:
        """address -> the names it was answered for within `window`, from dnsmasq's query log.
        When a name is an alias (CNAME), its addresses are credited to the name that was asked for.
        Lines whose time can't be read are ignored, so they can never keep an address alive."""
        p = Path(log_path)
        if not p.exists():
            return {}
        now = now or datetime.now()
        with open(p, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 8_000_000))
            text = f.read().decode("utf-8", "replace")
        out: dict[str, set[str]] = {}
        head: str | None = None
        line_re = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+: (\S+) (\S+) is (\S+)$")
        for line in text.splitlines():
            m = line_re.match(line)
            if not m or m.group(2) not in ("reply", "cached"):
                head = None  # a new query or anything else ends the current answer
                continue
            stamp, _, name, value = m.groups()
            if value == "<CNAME>":
                head = head or name
                continue
            try:
                when = datetime.strptime(f"{now.year} {stamp}", "%Y %b %d %H:%M:%S")
            except ValueError:
                continue
            if when > now + timedelta(days=1):  # log line from late December read in January
                when = when.replace(year=now.year - 1)
            if not timedelta(0) <= now - when + timedelta(minutes=5) or now - when > window:
                continue
            if re.fullmatch(r"[0-9A-Fa-f:.]{2,45}", value):
                out.setdefault(value, set()).add((head or name).lower().rstrip("."))
        return out

    def _restore_saved_elements(self) -> None:
        """At boot the sets are empty; refill them from the last hourly save if it is recent,
        so devices holding cached DNS answers keep working."""
        try:
            data = json.loads((self.store.dir / "learned.json").read_text())
            saved = _parse(data.get("saved_at"))
            if not saved or _now() - saved > timedelta(hours=24):
                return
            keep = domain_set_names(self.policy())
            ok = re.compile(r"[0-9A-Fa-f:.]{2,45}")
            learned = {k: [v for v in vals if isinstance(v, str) and ok.fullmatch(v)]
                       for k, vals in data.get("sets", {}).items() if k in keep and isinstance(vals, list)}
            self._restore_elements(learned)
        except (OSError, ValueError, AttributeError, TypeError, PolicyError):
            return

    # ------------------------------------------------------------ undo
    def undo_conflicts(self, change_id: str, current_policy: Policy | None = None) -> list[str]:
        """Rules this change touched that were changed again later (undo would overwrite that)."""
        entry = self._entry(change_id)
        if not entry:
            raise EngineError(f"no change {change_id}")
        before = {r.id: asdict(r) for r in Policy.from_dict(entry["before"]).rules}
        after = {r.id: asdict(r) for r in Policy.from_dict(entry["after"]).rules}
        current_policy = current_policy or self.policy()
        current = {r.id: asdict(r) for r in current_policy.rules}
        conflicts = []
        for rid in set(before) | set(after):
            if _comparable(before.get(rid)) == _comparable(after.get(rid)):
                continue  # this change didn't touch the rule
            if _comparable(current.get(rid)) == _comparable(after.get(rid)):
                continue  # still exactly as this change left it
            if rid not in current and rid in after and rid not in before:
                continue  # added by this change and since removed: nothing to undo
            if rid not in current:
                conflicts.append(f"'{after[rid]['title'] if rid in after else rid}' was deleted later")
            elif rid not in after:
                conflicts.append(f"'{current[rid]['title']}' was added again later")
            else:
                conflicts.append(f"'{current[rid]['title']}' was changed again later")
        for kind, key, old, new in lan_changes(Policy.from_dict(entry["before"]), Policy.from_dict(entry["after"])):
            records = current_policy.reservations if kind == "reservation" else current_policy.dns_records
            if records.get(key) not in (old, new):
                conflicts.append(f"{kind} {key} changed again later")
        for key, old, new in forward_changes(Policy.from_dict(entry["before"]), Policy.from_dict(entry["after"])):
            if current_policy.port_forwards.get(key) not in (old, new):
                conflicts.append(f"forward on {key[0].upper()} {key[1]} changed again later")
        return sorted(conflicts)

    def propose_undo(self, change_id: str, via: str = "cli", force: bool = False) -> dict:
        entry = self._entry(change_id)
        if not entry:
            raise EngineError(f"no change {change_id}")
        if entry.get("kind") in self.SET_KINDS:
            raise EngineError("saving or deleting a rule set can't be undone; save the set again instead")
        if entry["status"] != "confirmed":
            raise EngineError(f"that change is {entry['status'].replace('_', ' ')}, so there is nothing to undo")
        current = self.policy()
        conflicts = self.undo_conflicts(change_id, current)
        if conflicts and not force:
            raise UndoConflict("undoing this would overwrite later changes: " + "; ".join(conflicts)
                               + ". Undo the later change(s) first, or ask for the rules you want directly.")
        before = {r.id: r for r in Policy.from_dict(entry["before"]).rules}
        after = {r.id: r for r in Policy.from_dict(entry["after"]).rules}
        ops: list[dict] = []
        for rid in after:
            if rid not in before and current.get(rid):
                ops.append({"op": "remove_rule", "id": rid})
        for rid, r in before.items():
            if rid not in after and not current.get(rid):
                ops.append({"op": "add_rule", "rule": asdict(r)})
            elif rid in after and _comparable(asdict(after[rid])) != _comparable(asdict(r)):
                if current.get(rid):
                    ops.append({"op": "remove_rule", "id": rid})
                ops.append({"op": "add_rule", "rule": asdict(r)})
        old_policy, applied_policy = Policy.from_dict(entry["before"]), Policy.from_dict(entry["after"])
        ops.extend(restore_lan_ops(old_policy, applied_policy, current))
        ops.extend(restore_forward_ops(old_policy, applied_policy, current))
        if not ops:
            raise EngineError("nothing to undo: later changes already replaced what this change did")
        return self.propose(ops, f"Undo: {entry['summary']}", command=f"undo {change_id}", via=via, expected_base=current)

    # ------------------------------------------------------------ status
    def status(self) -> dict:
        pol = self.policy()
        counters, set_sizes = self._nft_stats()
        leases = self._leases()
        hist = self.store.history()
        rules = []
        for r in pol.rules:
            db = domain_set_base(r) if r.all_domains() else ""
            rules.append({
                **asdict(r),
                "plain": describe_rule(r),
                "domain_count": len(r.all_domains()),
                "domains": r.all_domains(),
                "learned_ips": set_sizes.get(f"{db}_v4", 0) + set_sizes.get(f"{db}_v6", 0) if db else 0,
                "bytes": counters.get(r.id, (0, 0))[1],
            })
        return {
            "wan": self._iface(self.config.wan_if),
            "lan": self._iface(self.config.lan_if),
            "lan_address": self.config.lan_address,
            "devices_seen": len(leases),
            "rules": rules,
            "port_forwards": pol.forwarding_records(),
            "reservation_count": len(pol.reservations),
            "dns_name_count": len(pol.dns_records),
            "rdp_forwards": [{"wan_port": p, "ip": ip} for p, ip in sorted(pol.rdp_forwards.items())],
            "blocked_packets": counters.get("blocked", (0, 0))[0],
            "recent_changes": list(reversed(hist))[:10],
            "pending": self.pending_change(),
            "needs_repair": self.needs_repair(),
            "activated": self.is_activated(),
            "off_unfinished": self.off_unfinished(),
            "reset_unfinished": self.reset_unfinished(),
            "init_pending": self._init_marker() is not None,
            "wan_admin": self._wan_admin_status(),
            "page": {"scheme": self.page_scheme(),
                     "fingerprint": self.certificate_fingerprint() if self.page_scheme() == "https" else None},
            "table_loaded": bool(set_sizes or counters) or self._table_loaded(),
            "proposals": self.open_proposals(),
            "rule_sets": self.rule_sets(),
            "recent_blocks": self.recent_blocks(leases),
        }

    def _iface(self, name: str) -> dict:
        try:
            data = json.loads(self.sys.run(["ip", "-j", "addr", "show", "dev", name], check=False, mutating=False) or "[]")
        except json.JSONDecodeError:
            data = []
        if not data:
            return {"name": name, "state": "unknown", "addresses": []}
        d = data[0]
        addrs = [f"{a['local']}/{a['prefixlen']}" for a in d.get("addr_info", []) if a.get("family") == "inet"]
        return {"name": name, "state": d.get("operstate", "unknown").lower(), "addresses": addrs}

    def _nft_stats(self) -> tuple[dict[str, tuple[int, int]], dict[str, int]]:
        counters: dict[str, tuple[int, int]] = {}
        sizes: dict[str, int] = {}
        try:
            raw = self.sys.run(["nft", "-j", "list", "table", "inet", TABLE], check=False, mutating=False)
            data = json.loads(raw) if raw.strip() else {}
        except (json.JSONDecodeError, EngineError):
            return counters, sizes
        for item in data.get("nftables", []):
            if "set" in item:
                sizes[item["set"]["name"]] = len(item["set"].get("elem", []))
            rule = item.get("rule")
            if rule and str(rule.get("comment", "")).startswith("fwagent:"):
                rid = rule["comment"].split(":", 1)[1]
                for ex in rule.get("expr", []):
                    if "counter" in ex:
                        p, b = counters.get(rid, (0, 0))
                        counters[rid] = (p + ex["counter"].get("packets", 0), b + ex["counter"].get("bytes", 0))
        return counters, sizes

    def _new_ssh_logins(self) -> dict[str, int] | None:
        """How many brand-new SSH logins the firewall has accepted on each side since its rules
        were last loaded (the counting lines in compiler.py). None if that can't be read."""
        try:
            raw = self.sys.run(["nft", "-j", "list", "table", "inet", TABLE], check=False, mutating=False)
            items = json.loads(raw).get("nftables", []) if raw.strip() else []
        except (ValueError, AttributeError, EngineError):
            return None
        counts: dict[str, int] = {}
        for item in items:
            rule = item.get("rule") if isinstance(item, dict) else None
            # Only the input chain's counting lines: a policy rule may be called "new-ssh-wan", and
            # its forward-chain counter carries the same comment.
            if not rule or rule.get("chain") != "input":
                continue
            comment = str(rule.get("comment", ""))
            if comment in ("fwagent:new-ssh-lan", "fwagent:new-ssh-wan"):
                side = comment.rsplit("-", 1)[1]
                for ex in rule.get("expr", []):
                    if "counter" in ex:
                        counts[side] = counts.get(side, 0) + int(ex["counter"].get("packets", 0))
        if "lan" not in counts:
            return None
        return {"lan": counts["lan"], "wan": counts.get("wan", 0)}

    def _leases(self) -> dict[str, dict]:
        """ip -> {mac, name} from dnsmasq's lease file plus configured devices."""
        out: dict[str, dict] = {}
        p = self.lease_file
        if p.exists():
            for line in p.read_text().splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0].isdigit() and (parts[0] == "0" or int(parts[0]) > time.time()):
                    out[parts[2]] = {"mac": parts[1].lower(), "name": parts[3] if parts[3] != "*" else parts[1]}
        by_mac = {d.mac: d.name for d in self.config.devices.values()}
        for v in out.values():
            v["name"] = by_mac.get(v["mac"], v["name"])
        return out

    def recent_blocks(self, leases: dict[str, dict] | None = None, since: str = "-1h", top: int = 10) -> list[dict]:
        leases = leases if leases is not None else self._leases()
        raw = self.sys.run(
            ["journalctl", "-k", "--since", since, "--grep", "fwagent-drop", "-o", "cat", "--no-pager"],
            check=False, mutating=False,
        )
        names = self._ip_names(str(self.dns_log))
        counts: dict[tuple[str, str, str], int] = {}
        for line in raw.splitlines():
            src = re.search(r"SRC=(\S+)", line)
            dst = re.search(r"DST=(\S+)", line)
            proto = re.search(r"PROTO=(\S+)", line)
            dpt = re.search(r"DPT=(\d+)", line)
            if not (src and dst):
                continue
            who = leases.get(src.group(1), {}).get("name", src.group(1))
            host = names.get(dst.group(1), dst.group(1))
            what = f"{host} {proto.group(1) if proto else ''}{'/' + dpt.group(1) if dpt else ''}".strip()
            key = (who, what, src.group(1))
            counts[key] = counts.get(key, 0) + 1
        ranked = sorted(counts.items(), key=lambda kv: -kv[1])[:top]
        return [{"device": k[0], "destination": k[1], "count": v} for k, v in ranked]

    @staticmethod
    def _ip_names(log_path: str = "/var/log/fwagent-dns.log", max_bytes: int = 4_000_000) -> dict[str, str]:
        """IP -> domain, from the tail of dnsmasq's query log ("reply host is 1.2.3.4")."""
        p = Path(log_path)
        if not p.exists():
            return {}
        with open(p, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - max_bytes))
            text = f.read().decode("utf-8", "replace")
        names: dict[str, str] = {}
        for m in re.finditer(r"(?:reply|cached) (\S+) is ([0-9a-fA-F:.]+)", text):
            names[m.group(2)] = m.group(1)
        return names
