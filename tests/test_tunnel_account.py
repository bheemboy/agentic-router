"""The admin.tunnel_account setting."""
from __future__ import annotations

import pytest

from fwagent.config import ConfigError

from test_review_fixes import make_cfg


def cfg_with(tmp_path, **admin):
    return make_cfg(tmp_path, admin=admin)[0]


def test_tunnel_account_is_off_unless_set(tmp_path):
    cfg = cfg_with(tmp_path)
    assert cfg.tunnel_account is None and cfg.tunnel_uid is None


def test_tunnel_account_is_read(tmp_path):
    assert cfg_with(tmp_path, tunnel_account="admin").tunnel_account == "admin"


@pytest.mark.parametrize("bad", ["root", "", "bad,name", "-x", "a b", 1001, ["admin"], True])
def test_bad_tunnel_account_is_refused(tmp_path, bad):
    with pytest.raises(ConfigError, match="admin.tunnel_account"):
        cfg_with(tmp_path, tunnel_account=bad)


def test_tunnel_uid_cannot_come_from_config_yaml(tmp_path):
    assert cfg_with(tmp_path, tunnel_account="admin", tunnel_uid=0).tunnel_uid is None


# ---------------------------------------------------------------- protected output lines
import shutil
import subprocess
from dataclasses import replace

from fwagent.compiler import compile_nft, tunnel_lines
from fwagent.policy import Policy, apply_ops
from fwagent.rulesets import config_fingerprint

EXPECTED_FOUR_LINES = [
    "meta skuid 1001 ct state established,related accept",
    'meta skuid 1001 oifname "lo" meta l4proto { tcp, udp } th dport 53 accept',
    'meta skuid 1001 oifname "eth1" ip daddr 192.168.10.0/24 meta l4proto tcp ct state new accept',
    'meta skuid 1001 counter reject comment "fwagent:tunnel-refused"',
]


def tunnel_cfg(tmp_path, uid=1001):
    return replace(cfg_with(tmp_path, tunnel_account="admin"), tunnel_uid=uid)


def output_chain(text):
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == "chain output {")
    end = next(i for i in range(start, len(lines)) if lines[i].strip() == "}")
    return [l.strip() for l in lines[start + 1:end] if not l.strip().startswith("type filter")]


def policy_with_rules():
    return apply_ops(Policy(), [{"op": "add_rule", "rule": {
        "id": "ntp", "title": "NTP", "domains": ["pool.ntp.org"], "protocol": "udp", "ports": [123]}}])


def test_no_tunnel_lines_when_off(tmp_path):
    assert "skuid" not in compile_nft(Policy(), cfg_with(tmp_path))
    assert "skuid" not in compile_nft(Policy(), cfg_with(tmp_path, tunnel_account="admin"))


def test_tunnel_lines_order(tmp_path):
    out = output_chain(compile_nft(Policy(), tunnel_cfg(tmp_path)))
    assert out == EXPECTED_FOUR_LINES


def test_tunnel_lines_reject_loopback_except_dns(tmp_path):
    lines = [l.strip() for l in tunnel_lines(tunnel_cfg(tmp_path))]
    assert [l for l in lines if '"lo"' in l] == [EXPECTED_FOUR_LINES[1]]
    assert lines[-1].endswith('reject comment "fwagent:tunnel-refused"') and "skuid 1001 counter" in lines[-1]


def test_tunnel_lines_never_depend_on_policy(tmp_path):
    cfg = tunnel_cfg(tmp_path)
    skuid = lambda pol: [l for l in compile_nft(pol, cfg).splitlines() if "skuid" in l]
    assert skuid(Policy()) == skuid(policy_with_rules()) and len(skuid(Policy())) == 4


def test_rule_set_fingerprint_ignores_tunnel_lines(tmp_path):  # rule 44
    pol, cfg = policy_with_rules(), cfg_with(tmp_path, tunnel_account="admin")
    assert config_fingerprint(pol.rules, cfg) == config_fingerprint(pol.rules, replace(cfg, tunnel_uid=1001))


def test_tunnel_ruleset_passes_nft_check(tmp_path):
    f = tmp_path / "t.nft"
    f.write_text(compile_nft(Policy(), tunnel_cfg(tmp_path)))
    if not shutil.which("nft"):
        pytest.skip("nft not installed")
    res = subprocess.run(["nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if "Operation not permitted" in res.stderr:
        pytest.skip("no permission for nft -c")
    assert res.returncode == 0, res.stderr


# ---------------------------------------------------------------- the engine: look up, record, check, warn
import json
from pathlib import Path

import yaml

from fwagent.engine import Engine, EngineError
from fwagent.policy import Store

from test_review_fixes import YT, FakeSystem, LiveFakeSystem, _confirmed_engine, apply_ok
from test_wan_admin import edit_config, nft_loads, record as recorded_admin, refused_apply, sshd_specs

TUNNELS = {"admin": {"tunnel_account": "admin"}}


def tunnel_engine(tmp_path, accounts=(("root", 0), ("admin", 1001)), groups=None, **extra):
    """A gateway not switched on yet, with a config.yaml (tunnels on by default) and an address
    on its WAN port."""
    extra = extra or dict(TUNNELS)
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg, raw = make_cfg(tmp_path, **extra)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw))
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem(), config_path=cfg_file)
    eng.sys.addrs["eth0"] = "203.0.113.7"
    eng.sys.accounts = list(accounts)
    eng.sys.groups = dict(groups or {})
    eng._start_watchdog = lambda change_id, nonce="": None
    return eng, cfg_file, raw


def tunnel_gateway(tmp_path, **kw):
    eng, cfg_file, raw = tunnel_engine(tmp_path, **kw)
    _, nonce = eng.activate_initial()
    assert eng.confirm_initial(nonce=nonce)
    return eng, cfg_file, raw


def ssh_says_for_admin(eng, **changes):
    """The SSH server's settings for the account admin differ (as a `Match User admin` block would)."""
    special = {k: v for k, v in {**eng.sys.sshd, **changes}.items() if v is not None}
    eng.sys.sshd_for = lambda spec: special if spec.startswith("user=admin,") else eng.sys.sshd


def test_init_records_the_account_and_number(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path)
    assert recorded_admin(eng)["tunnel_account"] == "admin" and recorded_admin(eng)["tunnel_uid"] == 1001
    assert "meta skuid 1001" in Path(eng.config.nft_path).read_text()
    wa = eng.status()["wan_admin"]
    assert wa["tunnel_account"] == "admin" and wa["tunnel_problem"] is None and wa["config_differs"] is False
    assert eng.settings_view()["admin"]["tunnel_account"] == "admin"
    assert eng.page_state() == "protecting"
    apply_ok(eng, [YT])                                              # ordinary changes work


def test_no_tunnel_keys_are_recorded_as_off(tmp_path):
    eng, _, _ = _confirmed_engine(tmp_path)
    assert recorded_admin(eng)["tunnel_account"] is None and recorded_admin(eng)["tunnel_uid"] is None
    assert eng.status()["wan_admin"]["tunnel_problem"] is None
    assert eng.settings_view()["admin"]["tunnel_account"] is None


@pytest.mark.parametrize("accounts,groups,match", [
    ([], {}, "no account named admin"),
    ([("admin", 999)], {}, "1000 or more"),
    ([("admin", 65534)], {}, "1000 or more"),
    ([("admin", 1001)], {"admin": ["sudo"]}, "sudo group")])
def test_init_refuses_an_unsuitable_account(tmp_path, accounts, groups, match):
    eng, _, _ = tunnel_engine(tmp_path, accounts=[("root", 0)] + accounts, groups=groups)
    with pytest.raises(EngineError, match=match):
        eng.activate_initial()
    assert not (eng.store.dir / "init-pending").exists() and not eng.is_activated()
    assert not nft_loads(eng)


def test_an_unsuitable_number_never_reaches_the_rules(tmp_path):
    # An account with number 0 under another name must never become `meta skuid 0 ... reject`.
    eng, _, _ = tunnel_engine(tmp_path, accounts=[("root", 0), ("admin", 0)])
    eng._reload_config()
    assert eng.config.tunnel_uid is None
    with pytest.raises(EngineError, match="1000 or more"):
        eng.activate_initial()


def test_apply_refuses_when_the_account_was_recreated(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path)
    eng.sys.accounts = [("root", 0), ("admin", 1002)]
    refused_apply(eng, "admin.*fw-agent init")
    assert "fw-agent init" in eng.status()["wan_admin"]["tunnel_problem"]
    assert eng.page_state() == "attention"
    assert "meta skuid 1001" in Path(eng.config.nft_path).read_text()


def test_apply_refuses_when_the_account_is_gone(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path)
    eng.sys.accounts = [("root", 0)]
    refused_apply(eng, "admin.*fw-agent init")
    assert eng.status()["wan_admin"]["tunnel_problem"] and eng.settings_view()   # no exception
    assert eng.page_state() == "attention"


def test_apply_refuses_when_the_account_joined_the_sudo_group(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path)
    eng.sys.groups = {"admin": ["admin", "sudo"]}
    refused_apply(eng, "sudo group")
    assert "sudo group" in eng.status()["wan_admin"]["tunnel_problem"]
    assert eng.page_state() == "attention"


def test_repair_names_the_way_out_when_the_account_changed(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path)
    e = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    eng.store.update_history(e["id"], status="needs_repair")
    eng.sys.accounts = [("root", 0), ("admin", 1002)]
    eng.sys.log.clear()
    with pytest.raises(EngineError) as err:
        eng.repair()
    assert not nft_loads(eng)
    said = str(err.value)
    # rule 26: only ways out that work while a repair is due (init refuses until it is done)
    assert "user number 1001" in said and "restart the gateway" in said
    assert "remove admin.tunnel_account" not in said


def test_the_account_changed_message_names_the_number_and_both_ways_out(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path)
    eng.sys.accounts = [("root", 0), ("admin", 1002)]
    prop = eng.propose([YT], "yt")
    with pytest.raises(EngineError) as err:
        eng.apply(prop["id"], approved_by="t")
    said = str(err.value)
    assert "user number 1001" in said and "remove admin.tunnel_account" in said and "fw-agent init" in said
    assert "user number 1001" in eng.status()["wan_admin"]["tunnel_problem"]


@pytest.mark.parametrize("key,value", [("allowstreamlocalforwarding", "yes"), ("allowtcpforwarding", "yes"),
    ("permittty", "yes"), ("forcecommand", "none"), ("x11forwarding", "yes"), ("allowagentforwarding", "yes"),
    ("permituserrc", "yes")])
def test_ssh_settings_for_the_tunnel_account_are_checked(tmp_path, key, value):
    eng, _, _ = tunnel_engine(tmp_path)
    ssh_says_for_admin(eng, **{key: value})
    with pytest.raises(EngineError, match=key) as err:
        eng.activate_initial()
    assert "Match User admin" in str(err.value)                      # says what to put in the SSH settings
    assert not (eng.store.dir / "init-pending").exists() and not nft_loads(eng)
    # Switched on while the settings were right, then changed: changes refused, status warns.
    eng2, _, _ = tunnel_gateway(tmp_path / "second")
    ssh_says_for_admin(eng2, **{key: value})
    refused_apply(eng2, key)
    assert key in eng2.status()["wan_admin"]["tunnel_problem"]


@pytest.mark.parametrize("key", ["allowstreamlocalforwarding", "allowtcpforwarding", "permittty",
                                 "forcecommand", "x11forwarding", "allowagentforwarding", "permituserrc"])
def test_a_missing_ssh_setting_is_a_problem(tmp_path, key):
    eng, _, _ = tunnel_engine(tmp_path)
    ssh_says_for_admin(eng, **{key: None})
    with pytest.raises(EngineError, match=key):
        eng.activate_initial()


def test_ssh_settings_for_the_tunnel_account_could_not_check_refuses(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path)
    eng.sys.sshd_for = lambda spec: None if spec.startswith("user=admin,") else eng.sys.sshd
    refused_apply(eng, "could not check")
    assert "could not check" in eng.status()["wan_admin"]["tunnel_problem"]
    eng.sys.sshd_for = None
    eng.sys.missing = ("sshd",)
    refused_apply(eng, "could not be checked")
    eng.sys.missing = ()
    eng.sys.addr_fail = {"eth0"}
    refused_apply(eng, "could not read the addresses")


def test_ssh_settings_are_asked_for_every_address_and_admin_port(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path, admin={"tunnel_account": "admin", "tcp_ports": [22, 2222]})
    eng.sys.log.clear()
    apply_ok(eng, [YT])
    specs = set(sshd_specs(eng))
    for laddr in ("203.0.113.7", "192.0.2.2", "192.168.10.1"):
        for port in (22, 2222):
            assert f"user=admin,host=fwagent-check,addr=192.0.2.1,laddr={laddr},lport={port}" in specs
    assert {s.split(",")[0] for s in specs} == {"user=admin"}       # WAN SSH is off: only the tunnel account
    assert any("laddr=2001:db8::2" in s for s in specs)


def test_no_admin_ports_is_could_not_check(tmp_path):
    eng, _, _ = tunnel_engine(tmp_path, admin={"tunnel_account": "admin", "tcp_ports": []})
    with pytest.raises(EngineError, match="could not be checked"):
        eng.activate_initial()
    assert not nft_loads(eng)


def test_ssh_settings_are_asked_for_a_client_on_the_lan(tmp_path):
    # A `Match Address 192.168.10.0/24` block that gives the account a TTY again must be caught.
    eng, _, _ = tunnel_gateway(tmp_path)
    bad = dict(eng.sys.sshd, permittty="yes")
    eng.sys.sshd_for = lambda spec: bad if spec.startswith("user=admin,") and ",addr=192.168.10.2," in spec else eng.sys.sshd
    refused_apply(eng, "permittty")
    eng.sys.sshd_for = None
    eng.sys.log.clear()
    apply_ok(eng, [YT])
    assert "user=admin,host=fwagent-check,addr=192.168.10.2,laddr=192.168.10.1,lport=22" in sshd_specs(eng)


def test_tunnels_off_asks_nothing_new(tmp_path):
    eng, _, _ = _confirmed_engine(tmp_path)
    called = []
    eng.sys.account_info = lambda name: called.append(name)
    eng.sys.log.clear()
    apply_ok(eng, [YT])
    eng.status(), eng.page_state(), eng.settings_view()
    assert not called and not sshd_specs(eng)


def test_no_record_install_cannot_turn_tunnels_on_by_apply(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    eng.sys.accounts = [("root", 0), ("admin", 1001)]
    (eng.store.dir / "init-confirmed").write_text("x")              # as written by versions before 0.1.8
    apply_ok(eng, [YT])
    edit_config(cfg_file, raw, tunnel_account="admin")
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="fw-agent init"):
        eng.apply(eng.propose([NTP_RULE], "ntp")["id"], approved_by="t")
    assert not nft_loads(eng)


NTP_RULE = {"op": "add_rule", "rule": {"id": "ntp", "title": "NTP", "domains": ["pool.ntp.org"],
                                       "protocol": "udp", "ports": [123]}}


def test_proposal_is_bound_to_the_tunnel_number(tmp_path):       # rule 28
    eng, _, _ = tunnel_gateway(tmp_path)
    prop = eng.propose([YT], "yt")
    assert [p["id"] for p in eng.open_proposals()] == [prop["id"]]
    eng.sys.accounts = [("root", 0), ("admin", 1002)]
    assert eng.open_proposals() == []                                # what it would enforce changed
    eng.sys.log.clear()
    with pytest.raises(EngineError):
        eng.apply(prop["id"], approved_by="t")
    assert not nft_loads(eng)


def test_built_matches_with_tunnels_on(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path)
    assert eng.settings_view()["built_matches"] is True
    assert eng.settings_view()["admin_differs"] is False


def test_old_record_without_tunnel_keys_is_not_a_difference(tmp_path):
    eng, _, _ = _confirmed_engine(tmp_path)
    path = eng.store.dir / "init-confirmed"
    marker = json.loads(path.read_text())
    for k in ("tunnel_account", "tunnel_uid"):
        marker["admin"].pop(k)
    path.write_text(json.dumps(marker))
    assert eng.status()["wan_admin"]["config_differs"] is False
    assert eng.settings_view()["admin_differs"] is False
    assert eng.settings_view()["built_matches"] is True
    apply_ok(eng, [YT])


def test_turning_tunnels_on_needs_init(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    eng.sys.accounts = [("root", 0), ("admin", 1001)]
    edit_config(cfg_file, raw, tunnel_account="admin")
    refused_apply(eng, "admin.tunnel_account")
    assert "skuid" not in Path(eng.config.nft_path).read_text()
    assert eng.status()["wan_admin"]["config_differs"] is True
    # ...and init switches them on
    _, nonce = eng.activate_initial()
    assert eng.confirm_initial(nonce=nonce)
    assert "meta skuid 1001" in Path(eng.config.nft_path).read_text()
    apply_ok(eng, [NTP_RULE])


def test_turning_tunnels_off_needs_init(tmp_path):
    eng, cfg_file, raw = tunnel_gateway(tmp_path)
    cfg_file.write_text(yaml.safe_dump({**raw, "admin": {}}))
    refused_apply(eng, "admin.tunnel_account")
    assert "meta skuid 1001" in Path(eng.config.nft_path).read_text()


def test_dry_run_without_the_account_shows_no_lines_and_says_why(tmp_path):
    cfg, _ = make_cfg(tmp_path, **TUNNELS)
    sys_ = FakeSystem()
    sys_.accounts = []
    eng = Engine(cfg, Store(cfg.state_dir), sys_)
    assert eng.config.tunnel_uid is None
    assert "skuid" not in compile_nft(eng.policy(), eng.config)
    assert any("admin" in n and "not on this machine" in n for n in eng.notes)


@pytest.mark.parametrize("uid", [0, 999, 65534])
def test_dry_run_with_an_unsuitable_number_shows_no_lines_and_says_why(tmp_path, uid):
    cfg, _ = make_cfg(tmp_path, **TUNNELS)
    sys_ = FakeSystem()
    sys_.accounts = [("admin", uid)]
    eng = Engine(cfg, Store(cfg.state_dir), sys_)
    assert "skuid" not in compile_nft(eng.policy(), eng.config)
    assert any("admin" in n and f"user number {uid}" in n for n in eng.notes)


def test_dry_run_with_the_account_shows_its_lines(tmp_path):
    cfg, _ = make_cfg(tmp_path, **TUNNELS)
    sys_ = FakeSystem()
    sys_.accounts = [("admin", 1001)]
    eng = Engine(cfg, Store(cfg.state_dir), sys_)
    assert "meta skuid 1001" in compile_nft(eng.policy(), eng.config) and not eng.notes


def test_dry_run_show_config_prints_the_note(tmp_path, capsys):
    from fwagent import cli
    cfg_file = tmp_path / "config.yaml"
    _, raw = make_cfg(tmp_path, admin={"tunnel_account": "fwagent-no-such-account"})
    raw["paths"]["sets_dir"] = str(tmp_path / "sets")
    cfg_file.write_text(yaml.safe_dump(raw))
    assert cli.main(["--config", str(cfg_file), "--dry-run", "show-config"]) == 0
    out = capsys.readouterr()
    assert "skuid" not in out.out
    assert "fwagent-no-such-account for SSH tunnels is not on this machine" in out.err


def _match_block(lines):
    """The lines of a `Match User admin` block (indentation ignored), up to the first line that
    is not part of it."""
    lines = [l.strip() for l in lines]
    i = lines.index("Match User admin")
    block = [lines[i]]
    for l in lines[i + 1:]:
        if not l or l.startswith("```") or l.startswith("systemctl"):
            break
        block.append(l)
    return block


def test_readme_match_block_is_the_one_the_engine_suggests(tmp_path):
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text().splitlines()
    eng, _, _ = tunnel_engine(tmp_path)
    ssh_says_for_admin(eng, allowtcpforwarding="yes")
    with pytest.raises(EngineError) as err:
        eng.activate_initial()
    suggested = _match_block(str(err.value).splitlines())
    assert len(suggested) > 5 and _match_block(readme) == suggested


# --- a failed first lookup must not leave the account unlimited (fail closed) -----------------

def test_init_refuses_when_the_first_lookup_failed_and_the_second_works(tmp_path):
    eng, _, _ = tunnel_engine(tmp_path)
    real, calls = eng.sys.account_info, []

    def flaky(name):
        calls.append(name)
        if len(calls) == 1:
            raise EngineError("simulated hiccup")
        return real(name)
    eng.sys.account_info = flaky
    with pytest.raises(EngineError, match="user number.*could not be looked up"):
        eng.activate_initial()
    assert not (eng.store.dir / "init-pending").exists() and not eng.is_activated()
    assert not nft_loads(eng)


def test_a_record_without_the_number_is_a_problem(tmp_path):
    eng, _, _ = tunnel_gateway(tmp_path)
    marker = eng.store.dir / "init-confirmed"
    data = json.loads(marker.read_text())
    data["admin"]["tunnel_uid"] = None                     # as an older bad init wrote it
    marker.write_text(json.dumps(data))
    assert "could not be looked up" in eng.status()["wan_admin"]["tunnel_problem"]
    assert eng.page_state() == "attention"
