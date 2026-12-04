"""Regression tests for the review findings (apply failure, reboot, dry-run, locking, approval, learned IPs)."""
import base64
import http.client
import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from fwagent import cli
from fwagent.compiler import domain_set_base
from fwagent.config import parse_config
from fwagent.engine import Engine, EngineError, System
from fwagent.policy import Store
from fwagent.web import hash_password

YT = {"op": "add_rule", "rule": {"id": "youtube", "title": "YouTube", "service": "youtube"}}
NTP = {"op": "add_rule", "rule": {"id": "ntp-global", "title": "NTP", "domains": ["ntp.global.net"],
                                   "protocol": "udp", "ports": [123]}}


class FakeSystem(System):
    """Records commands like a dry run, but can be told to fail specific ones."""
    ties_ports = False  # eth0/eth1 don't exist on the machine running the tests

    def __init__(self):
        super().__init__(dry_run=True)
        self.fail: list[tuple[list[str], int]] = []  # (command prefix, how many times)
        self.learned: dict[str, list[str]] = {}
        self.links = {"eth0", "eth1"}            # network ports this pretend machine has
        self.addrs = {"eth1": "192.168.10.1"}
        self.route_dev = "eth1"                  # which port a client address is reached through
        self.table = False                       # is our nft table loaded?
        self.inputs: list[str] = []
        # What the SSH server's settings say (None: it can't be asked). `sshd_for`, when set, is
        # called with the connection spec so answers can differ by address or port.
        self.sshd: dict[str, str] | None = {k: "no" for k in (
            "passwordauthentication", "kbdinteractiveauthentication", "hostbasedauthentication",
            "gssapiauthentication", "permitemptypasswords")}
        # ...and what it says for the account for SSH tunnels: tunnels to the LAN and nothing else.
        self.sshd.update({"allowstreamlocalforwarding": "no", "allowtcpforwarding": "local", "permittty": "no",
                          "x11forwarding": "no", "allowagentforwarding": "no", "permituserrc": "no",
                          "forcecommand": "/usr/sbin/nologin"})
        self.sshd_for = None
        self.accounts: list[tuple[str, int]] | None = [("root", 0)]   # (name, user number); None: can't be read
        self.groups: dict[str, list[str]] = {}    # each account's group names (primary and others)
        self.sshd_live: str | None = "publickey"  # login methods the RUNNING server offers (None: no answer)
        self.addrs6: dict[str, list[str]] = {}    # extra IPv6 addresses per port
        self.addr_fail: set[str] = set()          # ports whose address query fails
        # Brand-new SSH logins the firewall has accepted per side since its rules were loaded
        # (None: the counts can't be read).
        self.new_ssh: dict[str, int] | None = {"lan": 0, "wan": 0}
        # Listening TCP sockets as (address, port, program[, process id]); a program of None means
        # the row names no process. None for the whole list: the question can't be answered.
        self.listeners: list[tuple] | None = [("0.0.0.0", 22, "sshd")]
        self.web_pid, self.web_pid_known = 4242, True   # the status-page service's process id
        # What `systemctl is-active dnsmasq` and `sysctl -n net.ipv4.ip_forward` answer (the keep
        # checks of a rule-set switch). Set either to something else to make that check fail.
        self.dnsmasq_state = "active"
        self.ip_forward = "1"

    def has(self, command):
        return command not in getattr(self, "missing", ())

    def accounts_on_machine(self):
        if self.accounts is None:
            raise EngineError("could not read the account list: simulated")
        return list(self.accounts)

    def account_info(self, name):
        if self.accounts is None:
            raise EngineError("could not read the account list: simulated")
        for n, uid in self.accounts:
            if n == name:
                return uid, list(self.groups.get(name, []))
        return None

    def run(self, cmd, check=True, input=None, mutating=True):
        self.log.append(cmd)
        if input is not None:
            self.inputs.append(input)
        for i, (prefix, times) in enumerate(self.fail):
            if cmd[: len(prefix)] == prefix and times > 0:
                self.fail[i] = (prefix, times - 1)
                if check:
                    raise EngineError(f"{' '.join(cmd)} failed: simulated")
                return ""
        if cmd[:2] == ["nft", "-f"]:
            self.table = True
        if cmd[:3] == ["nft", "delete", "table"]:
            self.table = False
        if cmd[:3] == ["nft", "list", "tables"]:  # how the engine checks whether its table is loaded
            return "table ip filter\n" + ("table inet fwagent\n" if self.table else "")
        if cmd[:3] == ["nft", "list", "table"]:
            return "table inet fwagent {}" if self.table else ""
        if cmd[:5] == ["ip", "-j", "link", "show", "dev"]:
            return json.dumps([{"ifname": cmd[5]}]) if cmd[5] in self.links else ""
        if cmd[:2] == ["ss", "-H"]:
            if self.listeners is None:
                if check:
                    raise EngineError("ss failed: simulated")
                return ""
            out = ""
            for row in self.listeners:  # `prog` may be a list of (program, pid): a socket shared by several
                a, p, prog, pid = (tuple(row) + (1,))[:4]
                owners = prog if isinstance(prog, list) else [(prog, pid)] if prog else []
                users = ",".join(f'("{n}",pid={i},fd=3)' for n, i in owners)
                out += f"LISTEN 0 128 {a}:{p} 0.0.0.0:*" + (f" users:({users})" if users else "") + "\n"
            return out
        if cmd == ["systemctl", "is-active", "dnsmasq"]:
            return f"{self.dnsmasq_state}\n"
        if cmd == ["sysctl", "-n", "net.ipv4.ip_forward"]:
            return f"{self.ip_forward}\n"
        if cmd[:3] == ["systemctl", "show", "fwagent-web"]:
            return f"{self.web_pid}\n" if self.web_pid_known else ""
        if cmd[:3] == ["sshd", "-T", "-C"]:
            answers = self.sshd_for(cmd[3]) if self.sshd_for else self.sshd
            if answers is None:
                if check:
                    raise EngineError("sshd -T failed: simulated")
                return ""
            return "port 22\n" + "".join(f"{k} {v}\n" for k, v in answers.items())
        if cmd[0] == "ssh":  # asking the running SSH server which login methods it offers
            if check:
                raise EngineError(f"ssh failed: {cmd[-1]}: Permission denied ({self.sshd_live})." if self.sshd_live
                                  else "ssh failed: connect to host timed out")
            return ""
        if cmd[:5] == ["ip", "-j", "addr", "show", "dev"]:
            if cmd[5] not in self.links or cmd[5] in self.addr_fail:
                return ""
            info = [{"family": "inet", "local": self.addrs[cmd[5]], "prefixlen": 24}] if cmd[5] in self.addrs else []
            info += [{"family": "inet6", "local": a, "prefixlen": 64} for a in self.addrs6.get(cmd[5], [])]
            return json.dumps([{"operstate": "UP", "addr_info": info}])
        if cmd[:4] == ["ip", "-j", "route", "get"]:
            return json.dumps([{"dst": cmd[4], "dev": self.route_dev}])
        if cmd[:3] == ["nft", "-j", "list"]:
            items = [{"set": {"name": n, "elem": v}} for n, v in self.learned.items()]
            if self.table and self.new_ssh is not None:  # the counting lines for new SSH logins
                items += [{"rule": {"chain": "input", "comment": f"fwagent:new-ssh-{side}", "expr": [{"counter": {"packets": n, "bytes": 60 * n}}]}}
                          for side, n in self.new_ssh.items()]
            return json.dumps({"nftables": items}) if items else ""
        return ""


def make_cfg(tmp_path, **extra):
    raw = {
        "network": {"wan_interface": "eth0", "lan_interface": "eth1", "lan_address": "192.168.10.1/24"},
        "paths": {"state_dir": str(tmp_path / "state"), "nft_file": str(tmp_path / "fw.nft"),
                  "dnsmasq_file": str(tmp_path / "dnsmasq.d" / "fwagent.conf")},
        **extra,
    }
    return parse_config(raw), raw


@pytest.fixture
def eng(tmp_path):
    cfg, _ = make_cfg(tmp_path)
    return Engine(cfg, Store(cfg.state_dir), FakeSystem())


def apply_ok(eng, ops, summary="x"):
    e = eng.apply(eng.propose(ops, summary)["id"], approved_by="t")
    eng.confirm(e["id"])
    return e


# ---------------------------------------------------------------- finding 1
def test_live_failure_restores_previous_state(eng):
    apply_ok(eng, [NTP])
    nft_before = Path(eng.config.nft_path).read_text()
    dns_before = Path(eng.config.dnsmasq_path).read_text()
    eng.sys.fail = [(["systemctl", "restart", "dnsmasq"], 1)]  # fails once, restore's restart works
    prop = eng.propose([YT], "yt")
    with pytest.raises(EngineError, match="previous rules were put back"):
        eng.apply(prop["id"], approved_by="t")
    assert [r.id for r in eng.policy().rules] == ["ntp-global"]
    assert Path(eng.config.nft_path).read_text() == nft_before
    assert Path(eng.config.dnsmasq_path).read_text() == dns_before
    assert eng.pending_change() is None
    assert eng.store.history()[-1]["status"] == "failed"
    # the restored rules were loaded back into the kernel
    assert ["nft", "-f", str(eng.config.nft_path)] in eng.sys.log


def test_check_failure_changes_nothing_live(eng):
    apply_ok(eng, [NTP])
    eng.sys.log.clear()
    eng.sys.fail = [(["dnsmasq", "--test"], 1)]
    with pytest.raises(EngineError):
        eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    live = [c for c in eng.sys.log if c[:2] == ["nft", "-f"] or c[:2] == ["systemctl", "restart"]]
    assert live == []
    assert len(eng.store.history()) == 1


# ---------------------------------------------------------------- finding 2
def test_reboot_during_confirmation_window_undoes_change(eng):
    apply_ok(eng, [NTP])
    eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")  # never confirmed
    assert "youtube" in Path(eng.config.dnsmasq_path).read_text()
    eng.sys.log.clear()
    undone = eng.boot_recover(load=True)
    assert len(undone) == 1
    assert [r.id for r in eng.policy().rules] == ["ntp-global"]
    assert "youtube" not in Path(eng.config.nft_path).read_text()
    assert "youtube" not in Path(eng.config.dnsmasq_path).read_text()
    assert live_cmds(eng) == [["nft", "-f", str(eng.config.nft_path)]]  # no dnsmasq restart at boot
    assert eng.sys.log[-1] == ["sysctl", "-w", "net.ipv4.ip_forward=1"]   # routing on only after the load
    assert eng.store.history()[-1]["status"] == "rolled_back"


def test_expired_change_is_recovered_if_watchdog_died(eng):
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    eng.store.update_history(e["id"], confirm_by=past)
    with pytest.raises(EngineError, match="too late"):
        eng.confirm(e["id"])  # confirm runs recovery first, then refuses
    assert eng.policy().rules == []


def test_watchdog_after_confirm_does_nothing(eng):
    e = apply_ok(eng, [YT])
    eng.watchdog(e["id"], 0)
    assert eng.store.history()[-1]["status"] == "confirmed"
    assert [r.id for r in eng.policy().rules] == ["youtube"]


# ---------------------------------------------------------------- finding 3
def test_dry_run_never_touches_real_files(tmp_path, capsys):
    cfg, raw = make_cfg(tmp_path)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw))
    state = Path(cfg.state_dir)
    state.mkdir(parents=True)
    (state / "init-confirmed").write_text("x")
    (state / "policy.json").write_text(json.dumps({"version": 1, "rules": []}))
    for cmd in (["init"], ["show-config"], ["status"]):
        assert cli.main(["--config", str(cfg_file), "--dry-run", *cmd]) == 0
    assert (state / "init-confirmed").exists()
    assert not Path(cfg.nft_path).exists() and not Path(cfg.dnsmasq_path).exists()
    assert sorted(p.name for p in state.iterdir()) == ["init-confirmed", "policy.json"]


# ---------------------------------------------------------------- finding 4
def test_state_changes_are_serialized(eng):
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    done = threading.Event()

    def confirm():
        eng.confirm(e["id"])
        done.set()

    with eng._lock():
        t = threading.Thread(target=confirm)
        t.start()
        time.sleep(0.3)
        assert not done.is_set(), "confirm ran while another operation held the lock"
    t.join(2)
    assert done.is_set()


def test_one_pending_change_across_engines(tmp_path):
    cfg, _ = make_cfg(tmp_path)
    a = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    b = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    pa, pb = a.propose([YT], "yt"), b.propose([NTP], "ntp")
    a.apply(pa["id"], approved_by="t")
    with pytest.raises(EngineError, match="waiting for confirmation"):
        b.apply(pb["id"], approved_by="t")


# ---------------------------------------------------------------- finding 5
def _mcp_tools(engine, side="unknown"):
    from fwagent import mcp_server
    try:
        from mcp.server.mcpserver import MCPServer as S
    except ImportError:
        from mcp.server.fastmcp import FastMCP as S
    holder = {}
    orig = S.run
    S.run = lambda self, *a, **k: holder.setdefault("s", self)
    try:
        mcp_server.run(engine, side=side)
    finally:
        S.run = orig
    return holder["s"]


def test_chat_cannot_apply_by_default(eng):
    import asyncio
    pytest.importorskip("mcp")
    s = _mcp_tools(eng)
    names = [t.name for t in asyncio.run(s.list_tools())]
    assert "apply_change" not in names and "confirm_change" not in names
    res = asyncio.run(s.call_tool("propose_change", {"summary": "yt", "ops": [YT]}))
    assert "view_at" in str(res) and "fw-agent approve" in str(res)


def test_chat_can_apply_only_when_admin_opts_in(tmp_path):
    import asyncio
    pytest.importorskip("mcp")
    cfg, _ = make_cfg(tmp_path, chat_can_apply=True)
    eng = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    s = _mcp_tools(eng, side="wan")
    names = [t.name for t in asyncio.run(s.list_tools())]
    assert "apply_change" in names and "confirm_change" not in names   # chat never confirms: see Engine.confirm
    prop = eng.propose([YT], "yt", via="chat")
    res = str(asyncio.run(s.call_tool("apply_change", {"proposal_id": prop["id"]})))
    assert f"sudo fw-agent confirm {prop['id']}" in res and "brand-new login" in res
    e = eng.store.history()[-1]
    assert (e["applied_origin"], e["applied_side"], e["status"]) == ("chat", "wan", "pending_confirm")


def test_status_page_cannot_approve(tmp_path):
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
    cfg, _ = make_cfg(tmp_path)
    cfg.lan_address, cfg.web_port, cfg.web_password_hash = "127.0.0.1/8", port, hash_password("pw")
    eng = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    prop = eng.propose([YT], "yt", via="chat")
    from fwagent import web
    threading.Thread(target=web.serve, args=(eng,), daemon=True).start()
    time.sleep(0.5)
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}

    def req(method, path, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request(method, path, headers={**auth, **(headers or {})})
        r = c.getresponse()
        return r.status, r.read().decode(), r.getheader("Location")

    status, body, _ = req("GET", "/")
    assert "Waiting for approval" in body
    status, body, _ = req("GET", f"/proposal/{prop['id']}")
    assert status == 200 and "<form" not in body and "<button" not in body and "fw-agent approve" in body
    # The page is view-only: approving there is not possible, with or without a same-site Origin.
    assert req("POST", f"/approve/{prop['id']}")[0] == 405
    assert req("POST", f"/approve/{prop['id']}", {"Origin": f"http://127.0.0.1:{port}"})[0] == 405
    assert eng.policy().rules == [] and [p["id"] for p in eng.open_proposals()] == [prop["id"]]


def test_editing_domains_does_not_carry_old_addresses(eng):
    apply_ok(eng, [{"op": "add_rule", "rule": {"id": "site", "title": "s", "domains": ["a.example.com"], "ports": [443]}}])
    old = domain_set_base(eng.policy().get("site"))
    eng.sys.learned = {f"{old}_v4": ["198.51.100.7"]}
    eng.sys.log.clear()
    apply_ok(eng, [{"op": "remove_rule", "id": "site"},
                   {"op": "add_rule", "rule": {"id": "site", "title": "s", "domains": ["b.example.com"], "ports": [443]}}])
    new = domain_set_base(eng.policy().get("site"))
    assert new != old
    assert not any(c[:3] == ["nft", "add", "element"] for c in eng.sys.log)


def test_unchanged_domains_keep_their_addresses(eng):
    apply_ok(eng, [YT])
    name = domain_set_base(eng.policy().get("youtube"))
    eng.sys.learned = {f"{name}_v4": ["198.51.100.7"]}
    eng.sys.log.clear()
    apply_ok(eng, [NTP])
    assert ["nft", "add", "element", "inet", "fwagent", f"{name}_v4", "{ 198.51.100.7 }"] in eng.sys.log


# ================================================================ review 2
from types import SimpleNamespace

from fwagent.compiler import compile_nft
from fwagent.engine import NEEDS_REPAIR, UndoConflict
from fwagent.policy import Policy, apply_ops
from fwagent.web import _when, render_firewall, render_overview


class LiveFakeSystem(FakeSystem):
    """Like FakeSystem but reports dry_run=False, to exercise the non-dry-run CLI paths."""

    def __init__(self):
        super().__init__()
        self.dry_run = False


def test_proposed_timestamps_are_ignored_and_rendered_safely(eng):
    evil = '<img src=x onerror=alert(1)>'
    e = eng.apply(eng.propose([{"op": "add_rule", "rule": {**YT["rule"], "created_at": evil, "source": evil}}], "yt")["id"],
                  approved_by="t")
    eng.confirm(e["id"])
    r = eng.policy().get("youtube")
    assert r.created_at != evil and datetime.fromisoformat(r.created_at)
    assert r.source != evil
    # a bad value already on disk renders as a fixed placeholder, never as markup
    pol = json.loads(eng.store.policy_path.read_text())
    pol["rules"][0]["created_at"] = evil
    eng.store.policy_path.write_text(json.dumps(pol))
    st = eng.status()
    html = render_firewall(st) + render_overview(st)
    assert "onerror" not in html and "<img" not in html
    assert _when(evil) == "unknown time" and _when("<script>") == "unknown time"


def test_failed_reinit_keeps_boot_marker(tmp_path, monkeypatch):
    eng = live_engine(tmp_path)
    marker = eng.store.dir / "init-confirmed"
    args = SimpleNamespace(config="unused", force=False)
    monkeypatch.setattr(cli, "ssh_client_ip", lambda: None)
    eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")  # leaves a change pending
    with pytest.raises(EngineError, match="waiting for confirmation"):
        cli.cmd_init(eng, args)
    assert marker.exists()
    eng.confirm(eng.pending_change()["id"])
    eng.sys.fail = [(["dnsmasq", "--test"], 1)]  # invalid config
    with pytest.raises(EngineError):
        cli.cmd_init(eng, args)
    assert marker.exists()
    # a re-init on an activated gateway reloads, keeps the marker, and still needs confirming
    monkeypatch.setattr("builtins.input", lambda *_: "yes")
    assert cli.cmd_init(eng, args) == 0
    assert marker.exists() and not (eng.store.dir / "init-pending").exists()


def test_zero_prefix_stays_within_its_family(cfg_raw=None, tmp_path=None):
    cfg, _ = make_cfg(Path("/tmp/fwagent-test-zero"))
    p = apply_ops(Policy(), [{"op": "add_rule", "rule": {"id": "x", "title": "t", "cidrs": ["::/0", "203.0.113.0/24"], "ports": [443]}},
                             {"op": "add_rule", "rule": {"id": "y", "title": "t", "cidrs": ["0.0.0.0/0"], "ports": [22]}}])
    lines = [l for l in compile_nft(p, cfg).splitlines() if "accept" in l and ('fwagent:x"' in l or 'fwagent:y"' in l)]
    x = [l for l in lines if 'fwagent:x"' in l]
    y = [l for l in lines if 'fwagent:y"' in l]
    assert any("meta nfproto ipv6" in l for l in x) and any("ip daddr @r_x_net4" in l for l in x)
    assert all(("meta nfproto" in l) or ("daddr" in l) for l in x + y), "a cidr rule lost its family/destination match"
    assert y == [l for l in y if "meta nfproto ipv4" in l]


def test_undo_refuses_to_overwrite_later_changes(eng):
    apply_ok(eng, [YT])
    pause = apply_ok(eng, [{"op": "set_enabled", "id": "youtube", "enabled": False}])
    apply_ok(eng, [{"op": "remove_rule", "id": "youtube"}])
    assert eng.undo_conflicts(pause["id"]) == ["'YouTube' was deleted later"]
    with pytest.raises(UndoConflict, match="deleted later"):
        eng.propose_undo(pause["id"])
    forced = eng.propose_undo(pause["id"], force=True)
    assert any("ADD" in d for d in forced["diff"])


def test_undo_without_conflict_still_works(eng):
    add = apply_ok(eng, [YT])
    apply_ok(eng, [NTP])  # unrelated later change
    assert eng.undo_conflicts(add["id"]) == []
    e = eng.apply(eng.propose_undo(add["id"])["id"], approved_by="t")
    eng.confirm(e["id"])
    assert [r.id for r in eng.policy().rules] == ["ntp-global"]


def test_status_page_has_no_undo(tmp_path):
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
    cfg, _ = make_cfg(tmp_path)
    cfg.lan_address, cfg.web_port, cfg.web_password_hash = "127.0.0.1/8", port, hash_password("pw")
    eng = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    add = apply_ok(eng, [YT])
    from fwagent import web
    threading.Thread(target=web.serve, args=(eng,), daemon=True).start()
    time.sleep(0.5)
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("POST", f"/undo/{add['id']}", headers={"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode(),
                                                     "Origin": f"http://127.0.0.1:{port}"})
    r = c.getresponse()
    assert r.status == 405 and r.getheader("Allow") == "GET"
    assert eng.open_proposals() == [] and [x.id for x in eng.policy().rules] == ["youtube"]


def test_failed_live_rollback_is_not_reported_as_rolled_back(eng):
    apply_ok(eng, [NTP])
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    eng.sys.fail = [(["nft", "-f"], 1)]
    eng.rollback(e["id"], reason="test")
    entry = eng.store.history()[-1]
    assert entry["status"] == NEEDS_REPAIR and "simulated" in entry["rollback_error"]
    assert [r.id for r in eng.policy().rules] == ["ntp-global"]  # files/policy restored
    with pytest.raises(EngineError, match="fw-agent repair"):
        eng.apply(eng.propose([YT], "yt again")["id"], approved_by="t")
    assert eng.repair() == [e["id"]]
    assert eng.store.history()[-1]["status"] == "repaired"
    apply_ok(eng, [YT])  # unblocked


def test_apply_failure_with_failed_restore_needs_repair(eng):
    apply_ok(eng, [NTP])
    eng.sys.fail = [(["systemctl", "restart", "dnsmasq"], 2)]  # fails during apply AND during restore
    with pytest.raises(EngineError, match="fw-agent repair"):
        eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    assert eng.store.history()[-1]["status"] == NEEDS_REPAIR
    assert eng.status()["needs_repair"]


def test_boot_resolves_needs_repair(eng):
    apply_ok(eng, [NTP])
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    eng.sys.fail = [(["nft", "-f"], 1)]
    eng.rollback(e["id"], reason="t")
    assert eng.boot_recover(load=True) == [e["id"]]
    assert eng.store.history()[-1]["status"] == "repaired"


# ================================================================ review 3
from fwagent.config import ConfigError
from fwagent.policy import describe_diff


def live_engine(tmp_path, activated=True):
    cfg, _ = make_cfg(tmp_path)
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem())
    eng._start_watchdog = lambda change_id, nonce="": None  # no background processes in tests
    if activated:
        (eng.store.dir / "init-confirmed").write_text("x")
    return eng


def live_cmds(eng):
    return [c for c in eng.sys.log if c[:2] == ["nft", "-f"] or c[:2] == ["systemctl", "restart"]]



def test_boot_keeps_needs_repair_when_load_fails(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    eng.sys.fail = [(["nft", "-f"], 2)]  # rollback's load fails, then boot's load fails
    eng.rollback(e["id"], reason="t")
    with pytest.raises(EngineError):
        eng.boot_recover(load=True)
    assert eng.store.history()[-1]["status"] == NEEDS_REPAIR
    assert eng.boot_recover(load=True) == [e["id"]]  # next boot, load works
    assert eng.store.history()[-1]["status"] == "repaired"


def test_repair_with_nothing_to_repair_touches_nothing(tmp_path):
    eng = live_engine(tmp_path, activated=False)  # fresh, never initialised
    assert eng.repair() == []
    assert eng.sys.log == []
    assert not Path(eng.config.nft_path).exists() and not Path(eng.config.dnsmasq_path).exists()


def test_no_policy_change_before_or_during_first_activation(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    prop = eng.propose([YT], "yt")
    with pytest.raises(EngineError, match="not switched on yet"):
        eng.apply(prop["id"], approved_by="t")
    assert live_cmds(eng) == []
    assert eng.activate_initial()[0] == "first"
    with pytest.raises(EngineError, match="first activation is still waiting"):
        eng.apply(prop["id"], approved_by="t")
    assert eng.policy().rules == [] and eng.store.history() == []
    assert eng.confirm_initial()
    e = eng.apply(prop["id"], approved_by="t")
    eng.confirm(e["id"])
    assert not eng.deactivate_initial(nonce="old")  # a late init watchdog does nothing
    assert not eng.deactivate_initial()             # and can't switch off a confirmed firewall
    assert [r.id for r in eng.policy().rules] == ["youtube"]


def test_reboot_during_first_activation_restores_dns_config(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    dns = Path(eng.config.dnsmasq_path)
    dns.parent.mkdir(parents=True, exist_ok=True)
    dns.write_text("# what was there before init\n")
    eng.activate_initial()
    assert "dhcp" in dns.read_text() or "interface=" in dns.read_text()
    eng.sys.log.clear()
    eng.boot_recover()
    assert dns.read_text() == "# what was there before init\n"
    assert not Path(eng.config.nft_path).exists()
    assert not (eng.store.dir / "init-pending").exists() and not eng.is_activated()
    assert eng.sys.log == []  # nothing loaded, routing not switched on: the firewall stays off


def test_first_activation_expires_even_if_its_watchdog_died(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    eng.activate_initial()
    old = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    (eng.store.dir / "init-pending").write_text(json.dumps({"at": old, "nonce": "n", "kind": "first"}))
    assert eng.recover_expired() == ["init"]
    assert ["sysctl", "-w", "net.ipv4.ip_forward=0"] in eng.sys.log
    assert not (eng.store.dir / "init-pending").exists()
    assert ["nft", "delete", "table", "inet", "fwagent"] in eng.sys.log
    assert not eng.confirm_initial()


def test_approval_text_shows_every_changed_destination(eng):
    doms = ["a.example.com", "b.example.com", "c.example.com", "d.example.com"]
    apply_ok(eng, [{"op": "add_rule", "rule": {"id": "s", "title": "Sites", "domains": doms, "ports": [443]}}])
    new = doms[:3] + ["evil.example.net"]
    prop = eng.propose([{"op": "remove_rule", "id": "s"},
                        {"op": "add_rule", "rule": {"id": "s", "title": "Sites", "domains": new, "ports": [443]}}], "swap 4th")
    text = "\n".join(prop["diff"])
    assert "+ destination evil.example.net" in text and "- destination d.example.com" in text
    added = eng.propose([{"op": "add_rule", "rule": {"id": "t", "title": "T", "domains": doms, "ports": [443]}}], "add")
    assert all(d in added["diff"][0] for d in doms)
    yt = describe_diff(Policy(), apply_ops(Policy(), [YT]))[0]
    assert "gstatic.com" in yt and "more" not in yt  # service bundles are listed in full too


def test_ipv6_wide_rule_is_not_described_as_any_address():
    p = apply_ops(Policy(), [{"op": "add_rule", "rule": {"id": "x", "title": "t", "cidrs": ["::/0", "203.0.113.0/24"], "ports": [443]}}])
    line = describe_diff(Policy(), p)[0]
    assert "any IPv6 address" in line and "203.0.113.0/24" in line


@pytest.mark.parametrize("key,value", [("chat_can_apply", "false"), ("chat_can_apply", "true"), ("chat_can_apply", 1),
                                       ("allow_quic", "no"), ("log_blocked", 0), ("rollback_seconds", "60"),
                                       ("rollback_seconds", 0), ("rollback_seconds", True)])
def test_config_rejects_non_boolean_permissions(tmp_path, key, value):
    with pytest.raises(ConfigError, match=key):
        make_cfg(tmp_path, **{key: value})


def test_config_accepts_real_booleans(tmp_path):
    cfg, _ = make_cfg(tmp_path, chat_can_apply=True, allow_quic=False)
    assert cfg.chat_can_apply is True and cfg.allow_quic is False


# ================================================================ review 4 (independent review)
import os
import subprocess as sp

from fwagent.compiler import compile_dnsmasq
from fwagent.policy import PolicyError, Rule


def stamp(ago: timedelta = timedelta(0)) -> str:
    """A dnsmasq-style log time, `ago` in the past."""
    return (datetime.now() - ago).strftime("%b %d %H:%M:%S")


def staged_leftovers(eng):
    return [p for p in eng._staging() if p.exists()]


# ---- B1: boot fails closed
def test_history_survives_a_line_cut_short_by_power_loss(eng):
    apply_ok(eng, [NTP])
    with open(eng.store.dir / "history.jsonl", "a") as f:
        f.write('{"id": "abc", "sta')  # half-written line
    assert len(eng.store.history()) == 1
    eng.boot_recover(load=True)  # does not raise
    eng.status()


def test_boot_loads_rules_even_if_cleanup_fails(tmp_path, monkeypatch):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")  # left unconfirmed
    monkeypatch.setattr(eng, "_rollback_locked", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("disk problem")))
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="routing was left OFF"):
        eng.boot_recover()
    assert ["nft", "-f", str(eng.config.nft_path)] in eng.sys.log       # rules still protect the machine
    assert ["sysctl", "-w", "net.ipv4.ip_forward=1"] not in eng.sys.log  # but nothing unconfirmed carries traffic


def test_boot_command_never_raises_on_bad_config(tmp_path, capsys):
    bad = tmp_path / "config.yaml"
    bad.write_text("log_blocked: 'yes'\n")
    assert cli.main(["--config", str(bad), "boot"]) == 1
    assert "Traceback" not in capsys.readouterr().err


def test_boot_unit_loads_rules_before_python():
    unit = (Path(__file__).parent.parent / "deploy" / "fwagent-firewall.service").read_text()
    pre, start = unit.index("ExecStartPre="), unit.index("ExecStart=/")
    assert pre < start and "nft -f /etc/fwagent/fwagent.nft" in unit[pre:start]
    assert "init-confirmed" in unit[pre:start]


def test_routing_follows_the_rules(tmp_path):
    install = (Path(__file__).parent.parent / "install.sh").read_text()
    assert "ip_forward=1" not in install  # the installer never opens routing by itself
    eng = live_engine(tmp_path, activated=False)
    _, nonce = eng.activate_initial()
    on = eng.sys.log.index(["sysctl", "-w", "net.ipv4.ip_forward=1"])
    load = next(i for i, c in enumerate(eng.sys.log) if c[:2] == ["nft", "-f"])
    assert load < on  # routing only after the rules are in
    assert eng.deactivate_initial(nonce=nonce)
    assert eng.sys.log[-3:] != [] and ["sysctl", "-w", "net.ipv4.ip_forward=0"] in eng.sys.log
    eng2 = live_engine(tmp_path / "b")
    eng2.switch_off()
    assert ["sysctl", "-w", "net.ipv4.ip_forward=0"] in eng2.sys.log and not eng2.is_activated()


# ---- B2: init lock-out guards
def test_init_refuses_unknown_or_unaddressed_ports(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    eng.sys.links = {"eth0"}  # lan_interface mistyped / missing
    with pytest.raises(EngineError, match="no such network port"):
        eng.activate_initial()
    eng.sys.links = {"eth0", "eth1"}
    eng.sys.addrs = {"eth1": "10.9.9.9"}  # LAN port has a different address (ports swapped?)
    with pytest.raises(EngineError, match="does not have the address"):
        eng.activate_initial()
    assert live_cmds(eng) == [] and eng._init_marker() is None


def test_init_refuses_when_admin_comes_in_through_wan(tmp_path, monkeypatch):
    eng = live_engine(tmp_path, activated=False)
    eng.sys.route_dev = "eth0"
    monkeypatch.setattr(cli, "ssh_client_ip", lambda: "203.0.113.50")
    with pytest.raises(EngineError, match="locked out"):
        cli.cmd_init(eng, SimpleNamespace(config="x", force=False))
    assert live_cmds(eng) == []
    assert cli.admin_path_problem(eng, None) is None  # console: fine
    eng.sys.route_dev = "eth1"
    assert cli.admin_path_problem(eng, "192.168.10.50") is None  # LAN: fine


def test_ssh_client_ip_reads_environment(monkeypatch):
    monkeypatch.setenv("SSH_CONNECTION", "192.168.10.50 51000 192.168.10.1 22")
    assert cli.ssh_client_ip() == "192.168.10.50"


def test_init_needs_a_typed_yes_and_reload_is_undone_otherwise(tmp_path, monkeypatch):
    eng = live_engine(tmp_path, activated=False)
    monkeypatch.setattr(cli, "ssh_client_ip", lambda: None)
    args = SimpleNamespace(config="x", force=False)
    monkeypatch.setattr("builtins.input", lambda *_: "")  # just pressing Enter
    assert cli.cmd_init(eng, args) == 1
    assert not eng.is_activated() and not eng.sys.table
    monkeypatch.setattr("builtins.input", lambda *_: "yes")
    assert cli.cmd_init(eng, args) == 0
    assert eng.is_activated() and ["systemctl", "enable", "dnsmasq"] in eng.sys.log
    # re-init after a config edit, not confirmed: the previous rules come back, firewall stays on
    before = Path(eng.config.nft_path).read_text()
    eng.config.admin_tcp_ports = [2222]
    monkeypatch.setattr("builtins.input", lambda *_: "no")
    assert cli.cmd_init(eng, args) == 1
    assert Path(eng.config.nft_path).read_text() == before and eng.is_activated() and eng.sys.table


def test_stale_init_watchdog_cannot_undo_a_newer_attempt(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    _, first = eng.activate_initial()
    eng.deactivate_initial(nonce=first)
    _, second = eng.activate_initial()
    assert not eng.deactivate_initial(nonce=first)  # the first attempt's timer fires late
    assert eng.confirm_initial() and eng.is_activated()


# ---- B3: staging never left where dnsmasq reads it
def test_failed_checks_and_failed_go_live_leave_no_staging_files(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    conf_dir = Path(eng.config.dnsmasq_path).parent
    for prefix in (["nft", "-c"], ["dnsmasq", "--test"], ["nft", "-f"], ["systemctl", "restart", "dnsmasq"]):
        eng.sys.fail = [(prefix, 1)]
        with pytest.raises(EngineError):
            eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
        assert staged_leftovers(eng) == [], prefix
        assert [p.name for p in conf_dir.iterdir()] == ["fwagent.conf"], prefix
        assert eng.needs_repair() == [], prefix
    for p in eng._staging():
        assert p.parent != conf_dir or p.name.startswith(".")


@pytest.mark.skipif(not __import__("shutil").which("dnsmasq"), reason="dnsmasq not installed")
def test_real_dnsmasq_accepts_the_config_folder_after_a_failed_apply(tmp_path):
    cfg, _ = make_cfg(tmp_path)
    eng = Engine(cfg, Store(cfg.state_dir), System(dry_run=True))  # real read-only checks run
    apply_ok(eng, [YT])
    conf_dir = Path(cfg.dnsmasq_path).parent
    res = sp.run(["dnsmasq", "--test", f"--conf-dir={conf_dir},.dpkg-dist,.dpkg-old,.dpkg-new"], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


# ---- H1: config is re-read before every live change
def test_apply_uses_config_as_it_is_now_not_as_it_was_at_start(tmp_path):
    cfg, raw = make_cfg(tmp_path)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw))
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem(), config_path=cfg_file)
    eng._start_watchdog = lambda change_id, nonce="": None
    (eng.store.dir / "init-confirmed").write_text("x")
    raw["admin"] = {"tcp_ports": [2222]}
    cfg_file.write_text(yaml.safe_dump(raw))  # admin moves SSH while the service keeps running
    apply_ok(eng, [NTP])
    assert "tcp dport { 2222, 8080 }" in Path(cfg.nft_path).read_text()
    cfg_file.write_text("log_blocked: 'yes'\n")
    with pytest.raises(EngineError, match="config.yaml has a problem"):
        eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    assert eng.store.history()[-1]["status"] == "confirmed"  # nothing new was started


# ---- H2: removing a rule cuts its connections
def test_connections_are_cut_when_access_is_narrowed(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [YT])
    assert ["conntrack", "-F"] not in eng.sys.log      # adding a rule: nothing to cut
    apply_ok(eng, [NTP])
    assert ["conntrack", "-F"] not in eng.sys.log
    apply_ok(eng, [{"op": "set_enabled", "id": "youtube", "enabled": False}])
    assert ["conntrack", "-F"] in eng.sys.log          # pausing a rule cuts its connections
    eng.sys.log.clear()
    e = eng.apply(eng.propose([{"op": "set_enabled", "id": "youtube", "enabled": True}], "resume")["id"], approved_by="t")
    eng.rollback(e["id"], reason="t")
    assert ["conntrack", "-F"] in eng.sys.log          # so does a rollback


# ---- H3: learned addresses
def test_dns_cache_is_off_so_every_lookup_reaches_the_firewall(eng):
    apply_ok(eng, [YT])
    assert "cache-size=0" in Path(eng.config.dnsmasq_path).read_text().splitlines()


def test_rollback_keeps_learned_addresses(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [YT])
    name = domain_set_base(eng.policy().get("youtube"))
    eng.sys.learned = {f"{name}_v4": ["198.51.100.7"]}
    e = eng.apply(eng.propose([NTP], "ntp")["id"], approved_by="t")
    eng.sys.log.clear()
    eng.rollback(e["id"], reason="t")
    assert ["nft", "add", "element", "inet", "fwagent", f"{name}_v4", "{ 198.51.100.7 }"] in eng.sys.log


def test_refresh_restarts_the_clock_and_boot_restores_saved_addresses(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [YT])
    name = domain_set_base(eng.policy().get("youtube")) + "_v4"
    eng.sys.learned = {name: ["198.51.100.7", "198.51.100.8"], "r_gone_00000000_v4": ["203.0.113.9"]}
    log = tmp_path / "dns.log"
    log.write_text(f"{stamp()} dnsmasq[1]: reply www.youtube.com is 198.51.100.7\n")
    eng.dns_log = log
    assert eng.refresh_sets() == 1
    script = eng.sys.inputs[-1]
    assert f"delete element inet fwagent {name} {{ 198.51.100.7 }}" in script
    assert f"add element inet fwagent {name} {{ 198.51.100.7 }}" in script
    assert "198.51.100.8" not in script and "203.0.113.9" not in script
    eng.sys.log.clear()
    eng.boot_recover()
    adds = [c for c in eng.sys.log if c[:3] == ["nft", "add", "element"]]
    assert adds == [["nft", "add", "element", "inet", "fwagent", name, "{ 198.51.100.7, 198.51.100.8 }"]]


# ---- H4: long domain lists
def test_many_domains_never_make_an_overlong_dnsmasq_line(eng):
    doms = [f"subdomain-number-{i:02d}.example-long-name.com" for i in range(100)]
    apply_ok(eng, [{"op": "add_rule", "rule": {"id": "big", "title": "Big", "domains": doms, "ports": [443]}}])
    text = Path(eng.config.dnsmasq_path).read_text()
    assert max(len(l) for l in text.splitlines()) < 1000
    assert sum(l.startswith("nftset=/") for l in text.splitlines()) == 100


def test_domain_shared_by_too_many_rules_is_refused_at_proposal_time(eng):
    ops = [{"op": "add_rule", "rule": {"id": f"rule-with-a-long-name-number-{i:02d}", "title": "T",
                                       "domains": ["shared.example.com"], "ports": [443]}} for i in range(12)]
    with pytest.raises(PolicyError, match="too many rules"):
        eng.propose(ops, "x")


# ---- H5: the status page never confirms by itself
def _serve(tmp_path, activated=True):
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
    cfg, _ = make_cfg(tmp_path)
    cfg.lan_address, cfg.web_port, cfg.web_password_hash = "127.0.0.1/8", port, hash_password("pw")
    eng = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    from fwagent import web
    threading.Thread(target=web.serve, args=(eng,), daemon=True).start()
    time.sleep(0.5)
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:pw").decode()}
    origin = {"Origin": f"http://127.0.0.1:{port}"}

    def req(method, path, headers=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.putrequest(method, path, skip_host=True)
        c.putheader("Host", host or f"127.0.0.1:{port}")
        for k, v in {**auth, **(headers or {})}.items():
            if v is not None:
                c.putheader(k, v)
        c.putheader("Content-Length", "0")
        c.endheaders()
        r = c.getresponse()
        return r.status, r.read().decode(), r

    return eng, req, origin


def test_status_page_cannot_keep_or_undo_a_change(tmp_path):
    eng, req, origin = _serve(tmp_path)
    prop = eng.propose([YT], "yt", via="chat")
    eng.apply(prop["id"], approved_by="t")
    status, body, r = req("GET", "/")
    assert status == 200 and "lockout test" in body and f"fw-agent confirm {prop['id']}" in body
    csp = r.getheader("Content-Security-Policy")
    assert "'unsafe-inline'" not in csp.split("script-src")[1] and "form-action 'self'" in csp
    assert req("GET", f"/applied/{prop['id']}")[0] == 404           # that page is gone
    for action in ("confirm", "rollback"):
        assert req("POST", f"/{action}/{prop['id']}", origin)[0] == 405
    assert eng.pending_change()["id"] == prop["id"] and [r.id for r in eng.policy().rules] == ["youtube"]


# ---- L3: status page hardening
def test_web_rejects_other_host_names_and_limits_wrong_passwords(tmp_path):
    eng, req, origin = _serve(tmp_path)
    assert req("GET", "/", host="evil.example:8080")[0] == 421
    prop = eng.propose([YT], "yt")
    evil = {"Origin": "http://evil.example:8080"}
    assert req("GET", f"/proposal/{prop['id']}", evil, host="evil.example:8080")[0] == 421
    assert eng.policy().rules == []
    bad = {"Authorization": "Basic " + base64.b64encode(b"admin:wrong").decode()}
    codes = [req("GET", "/", bad)[0] for _ in range(11)]
    assert codes[:10] == [401] * 10 and codes[10] == 429
    assert req("GET", "/")[0] == 429  # even the right password waits now


def test_web_shows_when_the_firewall_is_off_or_not_loaded(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    from fwagent.web import render_overview
    assert "The firewall is off" in render_overview(eng.status())
    (eng.store.dir / "init-confirmed").write_text("x")
    html = render_overview(eng.status())
    assert "not loaded right now" in html and "Not protecting right now" in html
    assert eng.recover_expired() == []  # no rules file yet: nothing to load
    apply_ok(eng, [NTP])
    eng.sys.table = False  # something flushed all rules
    assert eng.recover_expired() == ["reloaded"] and eng.sys.table
    assert "not loaded" not in render_overview(eng.status())


def test_web_error_page_instead_of_traceback(tmp_path, monkeypatch):
    eng, req, origin = _serve(tmp_path)
    monkeypatch.setattr(Engine, "status", lambda self: 1 / 0)  # the page reads through its own engine object
    status, body, _ = req("GET", "/")
    assert status == 500 and "Unexpected problem" in body and "Traceback" not in body


# ---- M1 / M2: input checks
@pytest.mark.parametrize("rule,msg", [
    ({"id": "abc\n", "title": "t", "ports": [22]}, "rule id"),
    ({"id": "x", "title": "NTP ok\n\n\nhidden", "cidrs": ["0.0.0.0/0"]}, "title"),
    ({"id": "x", "title": "NTP: all devices → pool.ntp.org", "ports": [1]}, "title"),
    ({"id": "x", "title": "t", "cidrs": ["fe80::%x }; flush ruleset; #/64"]}, "bad address"),
    ({"id": "x", "title": "t", "cidrs": ["::ffff:192.168.10.0/120"]}, "bad address"),
    ({"id": "x", "title": "t", "ports": [1], "enabled": "false"}, "enabled"),
    ({"id": "x", "title": "t", "ports": ["22"]}, "whole numbers"),
    ({"id": "x", "title": "t", "ports": [True]}, "whole numbers"),
    ({"id": "x", "title": "t", "domains": "a.com"}, "must be a list"),
    ({"id": "x", "title": "t", "domains": ["a.com\nserver=6.6.6.6"], "ports": [1]}, "not a valid domain"),
    ({"id": 5, "title": "t"}, "text id"),
])
def test_odd_input_is_rejected(eng, rule, msg):
    with pytest.raises(PolicyError, match=msg):
        eng.propose([{"op": "add_rule", "rule": rule}], "x")


def test_set_enabled_needs_a_real_boolean(eng):
    apply_ok(eng, [YT])
    with pytest.raises(PolicyError, match="true or false"):
        eng.propose([{"op": "set_enabled", "id": "youtube", "enabled": "false"}], "x")


def test_addresses_are_shown_exactly_as_they_will_be_applied(eng):
    prop = eng.propose([{"op": "add_rule", "rule": {"id": "x", "title": "T", "ports": [443],
                                                    "cidrs": ["8.8.8.8/255.255.255.0", "10.0.0.0/8", "10.1.0.0/16"]}}], "x")
    assert "8.8.8.0/24" in prop["diff"][0] and "255.255.255.0" not in prop["diff"][0]
    e = eng.apply(prop["id"], approved_by="t")  # overlapping ranges no longer break the load
    nft = Path(eng.config.nft_path).read_text()
    assert "10.0.0.0/8" in nft and "10.1.0.0/16" not in nft


def test_summary_and_request_text_cannot_carry_line_breaks(eng):
    prop = eng.propose([YT], "Allow time sync\n\n\nADD nothing to see", command="x\r\ny\x1b[2J")
    assert "\n" not in prop["summary"] and "\n" not in prop["command"] and "\x1b" not in prop["command"]


def test_warnings_are_shown_before_the_change(eng):
    from fwagent.web import render_proposal
    prop = eng.propose([{"op": "add_rule", "rule": {"id": "x", "title": "Everything", "cidrs": ["0.0.0.0/0"]}}], "x")
    html = render_proposal(prop, True)
    assert html.index("Warning:") < html.index("ADD ")


# ---- M5: durable state
def test_state_files_are_written_atomically(eng, monkeypatch):
    synced = []
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(fd))
    apply_ok(eng, [NTP])
    assert len(synced) > 5
    assert not [p for p in eng.store.dir.rglob("*") if ".tmp" in p.name]


def test_damaged_proposal_or_policy_gives_a_clear_error(eng):
    prop = eng.propose([YT], "yt")
    (eng.store.dir / "proposals" / f"{prop['id']}.json").write_text('{"id": "')
    with pytest.raises(PolicyError, match="damaged"):
        eng.apply(prop["id"], approved_by="t")
    eng.store.policy_path.write_text("{")
    with pytest.raises(PolicyError, match="damaged"):
        eng.policy()


# ---- M6 / L4 / L5 / L7 and the rest
def test_ai_service_errors_are_reported_plainly(eng, monkeypatch, capsys):
    import fwagent.nl
    monkeypatch.setattr(fwagent.nl, "translate", lambda *a: (_ for _ in ()).throw(ConnectionError("no route")))
    with pytest.raises(RuntimeError, match="AI service"):
        cli.cmd_do(eng, "allow ntp", yes=True)
    monkeypatch.setattr(fwagent.nl, "translate", lambda *a: ["not", "a", "dict"])
    with pytest.raises(RuntimeError, match="AI service"):
        cli.cmd_do(eng, "allow ntp", yes=True)


def test_dry_run_runs_the_real_syntax_checks(tmp_path):
    import shutil
    if not shutil.which("nft"):
        pytest.skip("nft not installed")
    cfg, _ = make_cfg(tmp_path)
    eng = Engine(cfg, Store(cfg.state_dir), System(dry_run=True))
    eng.apply(eng.propose([YT], "yt")["id"], approved_by="t", rollback=False)
    assert ["nft", "-c", "-f", str(eng._staging()[0])] in eng.sys.log
    assert not any("nft" in n and "skipped" in n for n in eng.notes) or os.geteuid() != 0


def test_web_command_exits_cleanly_without_a_password(tmp_path, capsys):
    cfg, raw = make_cfg(tmp_path)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw))
    assert cli.main(["--config", str(cfg_file), "web"]) == cli.EXIT_NOT_CONFIGURED
    assert "RestartPreventExitStatus=78" in (Path(__file__).parent.parent / "deploy" / "fwagent-web.service").read_text()


def test_chat_cannot_flood_proposals(eng):
    import asyncio
    pytest.importorskip("mcp")
    s = _mcp_tools(eng)
    out = [str(asyncio.run(s.call_tool("propose_change", {"summary": f"s{i}", "ops": [YT]}))) for i in range(12)]
    assert sum("view_at" in o for o in out) == 10 and "already waiting" in out[-1]


def test_old_files_are_pruned(eng):
    e = apply_ok(eng, [NTP])
    old = time.time() - 40 * 86400
    for p in (eng.store.dir / "proposals" / f"{e['id']}.json", eng.store.dir / "backups" / e["id"]):
        os.utime(p, (old, old))
    (eng.store.dir / "backups" / "init").mkdir()
    os.utime(eng.store.dir / "backups" / "init", (old, old))
    assert eng.store.prune() == 2
    assert (eng.store.dir / "backups" / "init").exists()


def test_generated_rules_include_mss_clamp_and_pass_nft(tmp_path):
    import shutil
    cfg, _ = make_cfg(tmp_path)
    text = compile_nft(apply_ops(Policy(), [YT, NTP]), cfg)
    assert "tcp option maxseg size set rt mtu" in text
    if shutil.which("nft"):
        f = tmp_path / "x.nft"
        f.write_text(text)
        res = sp.run(["nft", "-c", "-f", str(f)], capture_output=True, text=True)
        if "not permitted" not in res.stderr:
            assert res.returncode == 0, res.stderr


# ================================================================ review 5
def test_change_applied_after_a_cut_off_history_line_is_still_recoverable(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    with open(eng.store.dir / "history.jsonl", "a") as f:
        f.write('{"id": "zz", "sta')  # power loss mid-write: no line ending
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")  # left unconfirmed
    assert eng.pending_change()["id"] == e["id"]                    # the reader still sees it
    assert e["id"] in eng.boot_recover()                            # and boot can undo it
    assert [r.id for r in eng.policy().rules] == ["ntp-global"]
    assert "youtube" not in Path(eng.config.nft_path).read_text()


def test_boot_keeps_routing_off_when_it_cannot_undo_and_recovers_later(tmp_path, monkeypatch):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    real = eng._rollback_locked
    monkeypatch.setattr(eng, "_rollback_locked", lambda *a, **k: (_ for _ in ()).throw(OSError("disk problem")))
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="routing was left OFF"):
        eng.boot_recover()
    assert ["sysctl", "-w", "net.ipv4.ip_forward=1"] not in eng.sys.log
    assert eng.pending_change()["id"] == e["id"]  # still on record, to be undone
    # once the problem is gone, the next command finishes the job and routing comes back
    monkeypatch.setattr(eng, "_rollback_locked", real)
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    eng.store.update_history(e["id"], confirm_by=past)
    real_run = eng.sys.run
    monkeypatch.setattr(eng.sys, "run", lambda cmd, **k: "0\n" if cmd[:2] == ["sysctl", "-n"] else real_run(cmd, **k))
    assert eng.recover_expired() == [e["id"], "reloaded"]
    assert [r.id for r in eng.policy().rules] == ["ntp-global"]
    assert ["sysctl", "-w", "net.ipv4.ip_forward=1"] in eng.sys.log


def test_init_is_on_record_before_anything_goes_live(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    seen = {}
    real_go_live = eng._go_live

    def spy(*a, **k):
        seen["marker"] = eng._init_marker()
        seen["backup"] = (eng.store.dir / "backups" / "init" / "policy.json").exists()
        return real_go_live(*a, **k)

    eng._go_live = spy
    _, nonce = eng.activate_initial()
    assert seen["marker"]["nonce"] == nonce and seen["backup"]


def test_process_death_during_init_is_undone_at_boot_or_by_recovery(tmp_path):
    for how in ("boot", "recovery"):
        eng = live_engine(tmp_path / how, activated=False)
        eng._go_live = lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt())  # killed mid-way
        with pytest.raises(KeyboardInterrupt):
            eng.activate_initial()
        assert eng._init_marker() is not None  # the attempt is on record
        eng2 = live_engine(tmp_path / how, activated=False)
        if how == "boot":
            assert "init" in eng2.boot_recover()
        else:
            m = eng2._init_marker()
            m["at"] = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
            (eng2.store.dir / "init-pending").write_text(json.dumps(m))
            assert eng2.recover_expired() == ["init"]
        assert eng2._init_marker() is None and not eng2.is_activated()
        assert ["sysctl", "-w", "net.ipv4.ip_forward=1"] not in eng2.sys.log


def test_init_marker_is_kept_until_undoing_has_worked(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    _, nonce = eng.activate_initial()
    eng.sys.fail = [(["sysctl", "-w", "net.ipv4.ip_forward=0"], 1)]
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="will be retried"):
        eng.deactivate_initial(nonce=nonce)
    assert eng._init_marker() is not None
    assert ["nft", "delete", "table", "inet", "fwagent"] not in eng.sys.log  # rules stay while routing is on
    assert eng.deactivate_initial(nonce=nonce) and eng._init_marker() is None


def test_reinit_reboot_restores_the_confirmed_files(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    eng.activate_initial()
    eng.confirm_initial()
    confirmed = Path(eng.config.nft_path).read_text()
    eng.config.admin_tcp_ports = [2222]
    eng.activate_initial()  # reload, never confirmed; then the gateway restarts
    assert Path(eng.config.nft_path).read_text() != confirmed
    assert "init" in eng.boot_recover()
    assert Path(eng.config.nft_path).read_text() == confirmed and eng.is_activated()


def test_switch_off_stops_routing_first_and_reports_failure(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    eng.sys.fail = [(["sysctl", "-w", "net.ipv4.ip_forward=0"], 1)]
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="left ON"):
        eng.switch_off()
    assert ["nft", "delete", "table", "inet", "fwagent"] not in eng.sys.log and eng.is_activated()
    eng.switch_off()
    off = eng.sys.log.index(["sysctl", "-w", "net.ipv4.ip_forward=0"], 1)
    assert off < eng.sys.log.index(["nft", "delete", "table", "inet", "fwagent"])
    assert not eng.is_activated()


def _chat_engine(tmp_path, allowed):
    cfg, raw = make_cfg(tmp_path, chat_can_apply=allowed)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw))
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem(), config_path=cfg_file)
    eng._start_watchdog = lambda change_id, nonce="": None
    (eng.store.dir / "init-confirmed").write_text("x")
    return eng, cfg_file, raw


def test_revoking_chat_permission_takes_effect_in_a_running_chat_session(tmp_path):
    import asyncio
    pytest.importorskip("mcp")
    eng, cfg_file, raw = _chat_engine(tmp_path, True)
    s = _mcp_tools(eng)  # session started while chat_can_apply was true
    call = lambda tool, **kw: str(asyncio.run(s.call_tool(tool, kw)))
    p1 = eng.propose([NTP], "ntp", via="chat")
    assert "change_id" in call("apply_change", proposal_id=p1["id"])
    raw["chat_can_apply"] = False
    cfg_file.write_text(yaml.safe_dump(raw))  # the admin revokes it; the session keeps running
    with pytest.raises(EngineError, match="not allowed"):   # keeping an agent's change needs the permission too
        eng.confirm(p1["id"], lockout_test=True)
    assert eng.pending_change()["id"] == p1["id"]  # not confirmed: it will roll back
    eng.rollback(p1["id"], reason="t")
    p2 = eng.propose([YT], "yt", via="chat")
    assert "not allowed" in call("apply_change", proposal_id=p2["id"])
    assert eng.policy().rules == [] and live_cmds(eng)[-1][:2] != ["nft", "-c"]
    e = eng.apply(p2["id"], approved_by="admin")  # a person can still approve it
    eng.confirm(e["id"])


def test_refresh_only_keeps_addresses_recently_answered_for_that_rule(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [YT, NTP])
    yt = domain_set_base(eng.policy().get("youtube")) + "_v4"
    ntp = domain_set_base(eng.policy().get("ntp-global")) + "_v4"
    eng.sys.learned = {yt: ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"], ntp: ["198.51.100.1"]}
    log = tmp_path / "dns.log"
    log.write_text("\n".join([
        f"{stamp(timedelta(days=3))} dnsmasq[1]: reply www.youtube.com is 198.51.100.2",      # old: ages out
        f"{stamp()} dnsmasq[1]: query[A] www.youtube.com from 192.168.10.50",
        f"{stamp()} dnsmasq[1]: reply www.youtube.com is <CNAME>",
        f"{stamp()} dnsmasq[1]: reply youtube-ui.l.google.com is 198.51.100.1",              # alias: credited to youtube.com
        f"{stamp()} dnsmasq[1]: query[A] other.example.org from 192.168.10.50",
        f"{stamp()} dnsmasq[1]: reply other.example.org is 198.51.100.3",                    # recent, but another site
        "garbage time dnsmasq[1]: reply www.youtube.com is 198.51.100.4",                    # unreadable time
    ]) + "\n")
    eng.dns_log = log
    assert eng.refresh_sets() == 1
    script = eng.sys.inputs[-1]
    assert f"add element inet fwagent {yt} {{ 198.51.100.1 }}" in script
    assert ntp not in script  # same address, but not answered for the NTP rule's domain
    for ip in ("198.51.100.2", "198.51.100.3", "198.51.100.4"):
        assert ip not in script


# ================================================================ review 6
def test_power_loss_during_confirmation_never_leaves_both_markers(tmp_path, monkeypatch):
    eng = live_engine(tmp_path, activated=False)
    _, nonce = eng.activate_initial()
    # power is lost at the worst moments: just before, and just after, the single state change
    real_replace = os.replace
    monkeypatch.setattr(os, "replace", lambda a, b: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        eng.confirm_initial(nonce=nonce)
    assert eng._init_marker() is not None and not eng.is_activated()  # still unconfirmed: boot undoes it
    monkeypatch.setattr(os, "replace", real_replace)
    monkeypatch.setattr(eng.sys, "run", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        eng.confirm_initial(nonce=nonce)  # dies right after the rename
    assert eng._init_marker() is None and eng.is_activated()            # confirmed, cleanly
    eng2 = live_engine(tmp_path)
    assert eng2.boot_recover() == [] and Path(eng2.config.nft_path).exists()


def test_boot_with_leftover_markers_from_an_older_version_ends_consistent(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    eng.activate_initial()
    (eng.store.dir / "init-confirmed").write_text("x")  # both markers, as 0.1.5 could leave behind
    assert "init" in eng.boot_recover()
    assert not eng.is_activated() and eng._init_marker() is None
    assert not Path(eng.config.nft_path).exists()
    assert ["sysctl", "-w", "net.ipv4.ip_forward=1"] not in eng.sys.log[-3:]


def test_boot_reports_an_activated_gateway_without_rules_file(tmp_path):
    eng = live_engine(tmp_path)  # marked as switched on, but there is no rules file
    with pytest.raises(EngineError, match="rules file .* is missing"):
        eng.boot_recover()
    assert ["sysctl", "-w", "net.ipv4.ip_forward=1"] not in eng.sys.log


def test_old_prompt_cannot_confirm_a_newer_activation(tmp_path, monkeypatch):
    eng = live_engine(tmp_path, activated=False)
    _, first = eng.activate_initial()
    eng.deactivate_initial(nonce=first)      # first attempt timed out
    _, second = eng.activate_initial()       # someone starts a second attempt
    assert not eng.confirm_initial(nonce=first)   # "yes" typed at the first prompt
    assert not eng.is_activated() and eng._init_marker()["nonce"] == second
    assert eng.confirm_initial(nonce=second) and eng.is_activated()
    # and the command-line prompt passes its own attempt's id
    eng3 = live_engine(tmp_path / "c", activated=False)
    monkeypatch.setattr(cli, "ssh_client_ip", lambda: None)
    seen = {}
    real = eng3.confirm_initial
    monkeypatch.setattr(eng3, "confirm_initial", lambda nonce=None: seen.setdefault("n", nonce) and real(nonce=nonce))
    monkeypatch.setattr("builtins.input", lambda *_: "yes")
    assert cli.cmd_init(eng3, SimpleNamespace(config="x", force=False)) == 0
    assert seen["n"] and len(seen["n"]) == 16


def test_failed_connection_reset_fails_the_change(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [YT])
    eng.sys.fail = [(["conntrack", "-F"], 1)]  # fails once: the restore's own reset then works
    prop = eng.propose([{"op": "remove_rule", "id": "youtube"}], "remove yt")
    with pytest.raises(EngineError, match="previous rules were put back"):
        eng.apply(prop["id"], approved_by="t")
    assert [r.id for r in eng.policy().rules] == ["youtube"] and eng.pending_change() is None
    eng.sys.fail = [(["conntrack", "-F"], 2)]  # fails during the change AND during the restore
    with pytest.raises(EngineError, match="fw-agent repair"):
        eng.apply(eng.propose([{"op": "remove_rule", "id": "youtube"}], "remove yt")["id"], approved_by="t")
    bad = eng.needs_repair()
    assert bad and "may still be open" in bad[0]["rollback_error"]


def test_failed_connection_reset_on_rollback_is_surfaced(tmp_path):
    eng = live_engine(tmp_path)
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    eng.sys.fail = [(["conntrack", "-F"], 1)]
    eng.rollback(e["id"], reason="t")
    assert eng.store.history()[-1]["status"] == NEEDS_REPAIR
    assert "fw-agent repair" in "".join(__import__("fwagent.web", fromlist=["x"]).render_overview(eng.status()))


def test_init_refuses_when_a_needed_program_is_missing(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    eng.sys.missing = ("conntrack",)
    with pytest.raises(EngineError, match="missing program.*conntrack"):
        eng.activate_initial()
    assert live_cmds(eng) == [] and eng._init_marker() is None


def test_off_then_repair_then_init_is_a_working_way_out(tmp_path, monkeypatch, capsys):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    eng.sys.fail = [(["nft", "-f"], 1)]
    eng.rollback(e["id"], reason="t")          # leaves needs_repair
    eng.switch_off()                           # switching off is still possible
    assert not eng.is_activated()
    with pytest.raises(EngineError, match="fw-agent repair"):
        eng.activate_initial()                 # init points to repair ...
    eng.sys.log.clear()
    assert eng.repair() == [e["id"]]           # ... and repair now works while off
    assert live_cmds(eng) == [] and not eng.sys.table                    # without switching anything on
    assert ["sysctl", "-w", "net.ipv4.ip_forward=1"] not in eng.sys.log
    assert eng.needs_repair() == [] and [r.id for r in eng.policy().rules] == ["ntp-global"]
    kind, nonce = eng.activate_initial()       # and init then switches on with the saved rules
    assert kind == "first" and eng.confirm_initial(nonce=nonce)
    assert "ntp" in Path(eng.config.nft_path).read_text() and "youtube" not in Path(eng.config.nft_path).read_text()


# ================================================================ review 7
def _file_engine(tmp_path, **extra):
    """An engine with a real config.yaml, as the long-running services have."""
    cfg, raw = make_cfg(tmp_path, **extra)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw))
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem(), config_path=cfg_file)
    eng._start_watchdog = lambda change_id, nonce="": None
    (eng.store.dir / "init-confirmed").write_text("x")
    return eng, cfg_file, raw


def test_changing_state_dir_under_a_running_service_blocks_changes(tmp_path):
    eng, cfg_file, raw = _file_engine(tmp_path)
    prop = eng.propose([NTP], "ntp")
    raw["paths"]["state_dir"] = str(tmp_path / "elsewhere")
    cfg_file.write_text(yaml.safe_dump(raw))
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="state_dir.*changed"):
        eng.apply(prop["id"], approved_by="t")
    assert live_cmds(eng) == [] and eng.store.history() == []
    with pytest.raises(EngineError, match="state_dir.*changed"):
        eng.propose([YT], "yt")
    assert not (tmp_path / "elsewhere").exists()


def test_rollback_timer_is_bound_to_the_store_that_recorded_the_change(tmp_path, monkeypatch):
    eng, cfg_file, raw = _file_engine(tmp_path)
    launched = {}
    monkeypatch.setattr(sp, "run", lambda cmd, **k: launched.setdefault("cmd", cmd) and SimpleNamespace(returncode=0))
    Engine._start_watchdog(eng, "abc123")
    cmd = launched["cmd"]
    assert cmd[cmd.index("--state-dir") + 1] == str(eng.store.dir)
    # the timer started that way finds the change even after config.yaml points elsewhere
    e = eng.apply(eng.propose([NTP], "ntp")["id"], approved_by="t")
    raw["paths"]["state_dir"] = str(tmp_path / "elsewhere")
    cfg_file.write_text(yaml.safe_dump(raw))
    args = SimpleNamespace(config=str(cfg_file), dry_run=False, state_dir=str(eng.store.dir))
    timer = cli.make_engine(args)
    assert timer.store.dir == eng.store.dir and timer.pending_change()["id"] == e["id"]
    timer.sys = eng.sys
    timer.watchdog(e["id"], 0)
    assert eng.store.history()[-1]["status"] == "rolled_back" and eng.policy().rules == []


def test_restore_goes_to_the_files_the_change_replaced(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    original = Path(eng.config.nft_path)
    before = original.read_text()
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    eng.config.nft_path = tmp_path / "moved.nft"  # config edited while the change is pending
    eng.rollback(e["id"], reason="t")
    assert original.read_text() == before and not (tmp_path / "moved.nft").exists()


def test_config_edit_that_changes_enforcement_invalidates_the_approval(tmp_path):
    eng, cfg_file, raw = _file_engine(tmp_path)
    rule = {"op": "add_rule", "rule": {"id": "ex", "title": "Example", "domains": ["example.com"], "ports": [443]}}
    prop = eng.propose([rule], "example over https")
    assert "TCP port 443" in prop["diff"][0] and prop["warnings"] == []
    raw["allow_quic"] = True
    cfg_file.write_text(yaml.safe_dump(raw))  # admin enables QUIC after the proposal was written
    assert eng.open_proposals() == []          # no longer offered for approval
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="edited since this was proposed"):
        eng.apply(prop["id"], approved_by="t")
    assert live_cmds(eng) == [] and eng.policy().rules == []
    fresh = eng.propose([rule], "example over https")  # a new proposal says what will really happen
    assert any("UDP port 443" in w and "allow_quic" in w for w in fresh["warnings"])
    e = eng.apply(fresh["id"], approved_by="t")
    assert "udp dport 443" in Path(eng.config.nft_path).read_text()


def test_unrelated_config_edit_does_not_invalidate_a_proposal(tmp_path):
    eng, cfg_file, raw = _file_engine(tmp_path)
    prop = eng.propose([NTP], "ntp")
    raw["rollback_seconds"] = 90
    cfg_file.write_text(yaml.safe_dump(raw))
    eng.apply(prop["id"], approved_by="t")


def test_rotated_password_stops_working_at_once(tmp_path):
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
    raw_admin = {"web_port": port, "web_password_hash": hash_password("old-password")}
    eng, cfg_file, raw = _file_engine(tmp_path, admin=raw_admin)
    raw["network"]["lan_address"] = "127.0.0.1/8"
    cfg_file.write_text(yaml.safe_dump(raw))
    eng.sys.addrs = {"eth1": "127.0.0.1"}
    eng._reload_config()
    from fwagent import web
    threading.Thread(target=web.serve, args=(eng,), daemon=True).start()
    time.sleep(0.5)

    def req(method, path, password):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request(method, path, headers={"Authorization": "Basic " + base64.b64encode(f"admin:{password}".encode()).decode(),
                                         "Origin": f"http://127.0.0.1:{port}", "Content-Length": "0"})
        r = c.getresponse()
        r.read()
        return r.status

    prop = eng.propose([NTP], "ntp")
    assert req("GET", "/", "old-password") == 200
    raw["admin"]["web_password_hash"] = hash_password("new-password")
    cfg_file.write_text(yaml.safe_dump(raw))  # rotated; the service is NOT restarted
    assert req("GET", f"/proposal/{prop['id']}", "old-password") == 401   # first request after rotation
    assert req("GET", f"/proposal/{prop['id']}", "new-password") == 200
    assert eng.policy().rules == [] and eng.store.history() == []
    cfg_file.write_text("admin: [broken\n")   # settings unreadable: locked, not open
    assert req("GET", "/", "new-password") == 503
    raw["admin"]["web_password_hash"] = ""
    cfg_file.write_text(yaml.safe_dump(raw))
    assert req("GET", "/", "") == 503


def test_off_reports_unfinished_shutdown_until_the_rules_are_really_gone(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    eng.sys.fail = [(["nft", "delete", "table"], 1)]
    with pytest.raises(EngineError, match="NOT finished"):
        eng.switch_off()
    assert eng.sys.table                                                  # rules still loaded
    assert ["sysctl", "-w", "net.ipv4.ip_forward=0"] in eng.sys.log      # routing is off and stays off
    st = eng.status()
    assert st["off_unfinished"] and not st["activated"]
    from fwagent.web import render_overview
    assert "Switch-off not finished" in render_overview(st)
    eng.sys.log.clear()
    assert eng.recover_expired() == []                                    # recovery never turns routing back on
    assert ["sysctl", "-w", "net.ipv4.ip_forward=1"] not in eng.sys.log
    eng.switch_off()                                                      # running it again finishes the job
    assert not eng.sys.table and not eng.status()["off_unfinished"]


def test_off_is_fine_when_the_rules_were_already_gone(tmp_path):
    eng = live_engine(tmp_path)
    eng.sys.table = False
    eng.switch_off()
    assert ["nft", "delete", "table", "inet", "fwagent"] not in eng.sys.log
    assert not eng.is_activated() and not eng.status()["off_unfinished"]


# ================================================================ review 8
FWD_ON = ["sysctl", "-w", "net.ipv4.ip_forward=1"]
FWD_OFF = ["sysctl", "-w", "net.ipv4.ip_forward=0"]
DEL_TABLE = ["nft", "delete", "table", "inet", "fwagent"]


def _confirmed_engine(tmp_path, **extra):
    """A gateway switched on the real way (`init`, then confirmed), with a config.yaml behind it."""
    cfg, raw = make_cfg(tmp_path, **extra)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw))
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem(), config_path=cfg_file)
    eng._start_watchdog = lambda change_id, nonce="": None
    _, nonce = eng.activate_initial()
    assert eng.confirm_initial(nonce=nonce)
    return eng, cfg_file, raw


def _fresh_cli_engine(cfg_file, system):
    """What a newly started `fw-agent` command gets: settings read from config.yaml as it is now."""
    fresh = cli.make_engine(SimpleNamespace(config=str(cfg_file), dry_run=False, state_dir=None))
    fresh.sys = system  # the same pretend machine
    fresh._start_watchdog = lambda change_id, nonce="": None
    return fresh


# ---- 1: file locations can't move under a running firewall
def test_moving_the_rules_or_dns_file_while_the_firewall_is_on_is_refused(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    apply_ok(eng, [NTP])
    nft_file, dns_file = Path(eng.config.nft_path), Path(eng.config.dnsmasq_path)
    nft_before, dns_before = nft_file.read_text(), dns_file.read_text()
    prop = eng.propose([YT], "yt")
    history_before = eng.store.history()
    for key, label in (("nft_file", "paths.nft_file"), ("dnsmasq_file", "paths.dnsmasq_file")):
        edited = {**raw, "paths": {**raw["paths"], key: str(tmp_path / "new" / key)}}
        cfg_file.write_text(yaml.safe_dump(edited))  # the admin edits the path while the firewall is on
        fresh = _fresh_cli_engine(cfg_file, eng.sys)
        eng.sys.log.clear()
        for attempt in (lambda: fresh.apply(prop["id"], approved_by="t"),   # a new command
                        lambda: eng.apply(prop["id"], approved_by="t"),     # the running service
                        fresh.activate_initial):                            # `fw-agent init` as a reload
            with pytest.raises(EngineError, match=label):
                attempt()
        # nothing live was touched, and nothing was staged or written at the new location
        assert live_cmds(eng) == [] and FWD_OFF not in eng.sys.log and DEL_TABLE not in eng.sys.log
        assert eng.sys.table and eng.store.history() == history_before and eng._init_marker() is None
        assert nft_file.read_text() == nft_before and dns_file.read_text() == dns_before
        assert not (tmp_path / "new").exists()
    cfg_file.write_text(yaml.safe_dump(raw))  # path put back: the same proposal applies, and undoing it
    eng.sys.log.clear()                       # brings the confirmed rules back instead of switching off
    e = eng.apply(prop["id"], approved_by="t")
    eng.rollback(e["id"], reason="t")
    assert eng.store.history()[-1]["status"] == "rolled_back"
    assert eng.sys.table and FWD_OFF not in eng.sys.log and DEL_TABLE not in eng.sys.log
    assert nft_file.read_text() == nft_before and [r.id for r in eng.policy().rules] == ["ntp-global"]


def test_install_from_before_the_location_record_is_protected_too(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    apply_ok(eng, [NTP])
    record = eng.store.dir / "active-paths.json"
    assert json.loads(record.read_text())["nft"] == str(eng.config.nft_path)
    record.unlink()  # as left by a version that did not keep this record
    edited = {**raw, "paths": {**raw["paths"], "nft_file": str(tmp_path / "new.nft")}}
    cfg_file.write_text(yaml.safe_dump(edited))
    fresh = _fresh_cli_engine(cfg_file, eng.sys)
    prop = fresh.propose([YT], "yt")
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="does not exist"):
        fresh.apply(prop["id"], approved_by="t")
    assert live_cmds(eng) == [] and FWD_OFF not in eng.sys.log and eng.sys.table
    assert not (tmp_path / "new.nft").exists() and not record.exists()
    # with config.yaml untouched, the next recovery pass (any command, or the status page) notes the locations
    cfg_file.write_text(yaml.safe_dump(raw))
    again = _fresh_cli_engine(cfg_file, eng.sys)
    assert again.recover_expired() == []
    assert json.loads(record.read_text()) == {"nft": str(eng.config.nft_path), "dnsmasq": str(eng.config.dnsmasq_path)}
    # and from then on a moved path is caught even if a file happens to exist at the new place
    (tmp_path / "new.nft").write_text("# something else\n")
    cfg_file.write_text(yaml.safe_dump(edited))
    with pytest.raises(EngineError, match="paths.nft_file"):
        _fresh_cli_engine(cfg_file, eng.sys).apply(prop["id"], approved_by="t")


def test_recovery_reloads_the_confirmed_rules_file_even_after_a_path_edit(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    confirmed = str(eng.config.nft_path)
    stale = tmp_path / "other.nft"
    stale.write_text("# not the confirmed rules\n")
    cfg_file.write_text(yaml.safe_dump({**raw, "paths": {**raw["paths"], "nft_file": str(stale)}}))
    fresh = _fresh_cli_engine(cfg_file, eng.sys)
    eng.sys.table = False  # something flushed the rules
    eng.sys.log.clear()
    assert fresh.recover_expired() == ["reloaded"]
    assert live_cmds(eng) == [["nft", "-f", confirmed]]
    eng.sys.log.clear()
    assert _fresh_cli_engine(cfg_file, eng.sys).boot_recover() == []  # the same at boot
    assert live_cmds(eng) == [["nft", "-f", confirmed]]


def test_change_is_refused_when_a_confirmed_file_has_gone_missing(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)  # config.yaml is never edited in this test
    apply_ok(eng, [NTP])
    nft_file, dns_file = Path(eng.config.nft_path), Path(eng.config.dnsmasq_path)
    prop = eng.propose([YT], "yt")
    for victim in (nft_file, dns_file):
        saved = victim.read_text()
        victim.unlink()  # the file disappears while the rules are loaded
        eng.sys.log.clear()
        with pytest.raises(EngineError, match="is missing"):
            eng.apply(prop["id"], approved_by="t")
        assert live_cmds(eng) == [] and FWD_OFF not in eng.sys.log and DEL_TABLE not in eng.sys.log
        assert eng.sys.table and len(eng.store.history()) == 1 and staged_leftovers(eng) == []
        victim.write_text(saved)
    nft_file.unlink()
    kind, nonce = eng.activate_initial()  # `fw-agent init` stays the way to rebuild the files
    assert kind == "reload" and eng.confirm_initial(nonce=nonce) and nft_file.exists()
    eng.apply(prop["id"], approved_by="t")  # and then the change goes through


def test_boot_fallback_loads_the_confirmed_rules_file_and_respects_a_switch_off(tmp_path, monkeypatch):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    confirmed = str(eng.config.nft_path)
    stale = tmp_path / "other.nft"
    stale.write_text("# not the confirmed rules\n")
    cfg_file.write_text(yaml.safe_dump({**raw, "paths": {**raw["paths"], "nft_file": str(stale)}}))
    fresh = _fresh_cli_engine(cfg_file, eng.sys)
    fresh.boot_recover = lambda: (_ for _ in ()).throw(EngineError("clean-up failed"))
    monkeypatch.setattr(cli, "make_engine", lambda args: fresh)
    eng.sys.log.clear()
    assert cli.main(["--config", str(cfg_file), "boot"]) == 1
    assert live_cmds(eng) == [["nft", "-f", confirmed]]  # never the file config.yaml names now
    (eng.store.dir / "off-pending").write_text("x")
    eng.sys.log.clear()
    assert cli.main(["--config", str(cfg_file), "boot"]) == 1
    assert live_cmds(eng) == []


# ---- 2: a config file that has gone missing locks, it does not fall back to remembered settings
def test_missing_config_file_fails_closed_for_a_running_service(tmp_path):
    eng, cfg_file, raw = _file_engine(tmp_path, chat_can_apply=True,
                                      admin={"web_password_hash": hash_password("a-long-password")})
    assert eng.credentials()[0] == "admin"
    spare = eng.propose([YT], "yt", via="chat")
    e = eng.apply(eng.propose([NTP], "ntp", via="chat")["id"], approved_by="chat user", origin="chat")
    cfg_file.unlink()  # config.yaml disappears under the running status page and chat server
    with pytest.raises(EngineError, match="config.yaml has a problem"):
        eng.credentials()                              # the status page locks (503)
    with pytest.raises(EngineError, match="config.yaml has a problem"):
        eng.confirm(e["id"], origin="chat")            # the remembered chat permission is not used
    assert eng.pending_change()["id"] == e["id"]
    assert eng.open_proposals() == []                  # nothing is offered for approval
    eng.rollback(e["id"], reason="t")                  # undoing never depends on config.yaml
    assert eng.store.history()[-1]["status"] == "rolled_back" and eng.policy().rules == []
    eng.sys.log.clear()
    for origin in ("chat", "human"):
        with pytest.raises(EngineError, match="config.yaml has a problem"):
            eng.apply(spare["id"], approved_by="t", origin=origin)
    with pytest.raises(EngineError, match="config.yaml has a problem"):
        eng.propose([NTP], "ntp")
    with pytest.raises(EngineError, match="config.yaml has a problem"):
        eng.activate_initial()
    assert live_cmds(eng) == [] and len(eng.store.history()) == 1
    cfg_file.write_text(yaml.safe_dump(raw))           # the file comes back: service resumes by itself
    assert eng.credentials()[0] == "admin"
    eng.apply(spare["id"], approved_by="t")


def test_engines_without_a_config_file_and_dry_runs_work_as_before(tmp_path):
    mem = live_engine(tmp_path / "mem")  # built from settings in memory: there is no file to lose
    apply_ok(mem, [NTP])
    cfg, _ = make_cfg(tmp_path / "dry")
    dry = Engine(cfg, Store(cfg.state_dir), FakeSystem(), config_path=tmp_path / "not-there.yaml")
    e = dry.apply(dry.propose([NTP], "ntp")["id"], approved_by="t")  # a dry run never re-reads the file
    dry.confirm(e["id"])


# ---- 3: a recorded switch-off wins over a leftover "switched on" marker
def _off_cut_short(tmp_path):
    """`fw-agent off` dies right after recording the decision, before marking the gateway off.
    Returns a new engine, as the next process or the next boot would have."""
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    eng._finish_off_locked = lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        eng.switch_off()
    assert (eng.store.dir / "off-pending").exists() and (eng.store.dir / "init-confirmed").exists()
    return live_engine(tmp_path, activated=False)  # the markers on disk are left exactly as they were


def test_boot_after_an_interrupted_switch_off_stays_off(tmp_path):
    eng = _off_cut_short(tmp_path)  # after a restart the kernel has no rules loaded
    assert not eng.is_activated()
    eng.sys.fail = [(FWD_OFF, 1)]
    with pytest.raises(EngineError, match="could not finish switching the firewall off"):
        eng.boot_recover()              # even a boot that can't finish the job loads and routes nothing
    assert live_cmds(eng) == [] and FWD_ON not in eng.sys.log
    assert (eng.store.dir / "off-pending").exists() and not eng.is_activated()
    assert eng.boot_recover(load=True) == []   # the next boot finishes it
    assert live_cmds(eng) == [] and FWD_ON not in eng.sys.log and not eng.sys.table
    assert not (eng.store.dir / "off-pending").exists() and not (eng.store.dir / "init-confirmed").exists()
    assert eng.boot_recover() == [] and live_cmds(eng) == []  # and later boots stay off
    unit = (Path(__file__).parent.parent / "deploy" / "fwagent-firewall.service").read_text()
    pre = next(line for line in unit.splitlines() if line.startswith("ExecStartPre="))
    assert "! -e /var/lib/fwagent/off-pending" in pre  # the pre-loader honours the switch-off too


def test_recovery_after_an_interrupted_switch_off_finishes_it_and_can_retry(tmp_path):
    eng = _off_cut_short(tmp_path)
    eng.sys.table = True  # no restart: the rules are still loaded
    st = eng.status()     # reading status changes nothing and already reports the gateway as off
    assert not st["activated"] and st["off_unfinished"] and (eng.store.dir / "off-pending").exists()
    with pytest.raises(EngineError, match="switched off"):
        eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    eng.sys.fail = [(DEL_TABLE, 1)]
    assert eng.recover_expired() == []  # first pass can't remove the rules: stays pending, stays off
    assert eng.sys.table and eng.status()["off_unfinished"] and not eng.is_activated()
    assert not (eng.store.dir / "init-confirmed").exists()
    assert eng.recover_expired() == []  # the next pass finishes the job
    assert not eng.sys.table and not eng.status()["off_unfinished"] and not eng.is_activated()
    assert live_cmds(eng) == [] and FWD_ON not in eng.sys.log


def test_init_after_an_interrupted_switch_off_is_a_clean_first_activation(tmp_path):
    eng = _off_cut_short(tmp_path)
    kind, nonce = eng.activate_initial()
    assert kind == "first" and not (eng.store.dir / "off-pending").exists()
    assert eng.deactivate_initial(nonce=nonce)  # not confirmed: nothing may be left marked as on
    assert not eng.is_activated() and not (eng.store.dir / "init-confirmed").exists() and not eng.sys.table


# ---- 4: "not listed" and "could not check" are different answers
def test_table_check_tells_absent_from_unknown(tmp_path):
    eng = live_engine(tmp_path)
    answers = {"out": "table ip filter\ntable inet fwagent\n"}

    def run(cmd, **k):
        if isinstance(answers["out"], Exception):
            raise answers["out"]
        return answers["out"]

    eng.sys.run = run
    assert eng._table_state() is True
    answers["out"] = "table ip filter\ntable inet fwagent2\ntable ip fwagent\n"  # similar names are not ours
    assert eng._table_state() is False
    answers["out"] = ""  # the query worked and lists nothing
    assert eng._table_state() is False
    answers["out"] = EngineError("nft list tables failed: Operation not permitted")
    assert eng._table_state() is None and eng._table_loaded() is False


def test_off_is_not_reported_done_when_the_rules_cannot_be_checked(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    eng.sys.log.clear()
    eng.sys.fail = [(["nft", "list", "tables"], 2), (DEL_TABLE, 1)]  # can't look, and removing fails
    with pytest.raises(EngineError, match="NOT finished.*could not check"):
        eng.switch_off()
    assert eng.sys.table and DEL_TABLE in eng.sys.log        # removal was still attempted
    assert (eng.store.dir / "off-pending").exists() and eng.status()["off_unfinished"]
    assert not eng.is_activated() and FWD_ON not in eng.sys.log
    eng.sys.fail = [(["nft", "list", "tables"], 2)]          # still can't look, before or after removing
    assert eng.recover_expired() == []
    assert eng.status()["off_unfinished"]                    # stays pending while it is uncertain
    eng.sys.fail = []
    eng.switch_off()                                         # the check works again: finished
    assert not eng.sys.table and not eng.status()["off_unfinished"]


def test_failed_check_does_not_reload_and_missing_rules_still_do(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    eng.sys.log.clear()
    eng.sys.fail = [(["nft", "list", "tables"], 1)]
    assert eng.recover_expired() == [] and live_cmds(eng) == []  # unknown: don't wipe the learned addresses
    eng.sys.table = False
    assert eng.recover_expired() == ["reloaded"] and eng.sys.table


def test_unknown_table_state_never_switches_routing_on(tmp_path, monkeypatch):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    eng.sys.log.clear()
    real_run = eng.sys.run  # routing is reported as off for the whole test
    monkeypatch.setattr(eng.sys, "run", lambda cmd, **k: "0\n" if cmd[:2] == ["sysctl", "-n"] else real_run(cmd, **k))
    eng.sys.fail = [(["nft", "list", "tables"], 1)]
    assert eng.recover_expired() == []                       # can't tell whether the rules are loaded
    assert FWD_ON not in eng.sys.log and live_cmds(eng) == []
    assert eng.recover_expired() == ["reloaded"]             # the check works again: rules are there
    assert FWD_ON in eng.sys.log and live_cmds(eng) == []    # so routing comes back, with no reload
