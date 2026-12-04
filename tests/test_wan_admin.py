"""WAN-side admin access, the view-only status page and the lockout test (v0.1.8)."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from fwagent.compiler import compile_nft
from fwagent.config import ConfigError
from fwagent.engine import Engine, EngineError
from fwagent.policy import Policy, Store

from test_review_fixes import (NTP, YT, FakeSystem, LiveFakeSystem, _confirmed_engine, apply_ok,
                               make_cfg)


def cfg_with(tmp_path, **admin):
    return make_cfg(tmp_path, admin=admin)[0]


# ---------------------------------------------------------------- settings

def test_wan_access_is_off_unless_set(tmp_path):
    for c in (cfg_with(tmp_path), cfg_with(tmp_path, wan_sources=None)):
        assert c.wan_sources is None and c.wan_status_page is False and c.wan_sources_plain == ""


def test_wan_sources_any_and_lists(tmp_path):
    assert cfg_with(tmp_path, wan_sources="any").wan_sources == ["0.0.0.0/0", "::/0"]
    assert cfg_with(tmp_path, wan_sources="any").wan_sources_plain == "any address"
    c = cfg_with(tmp_path, wan_sources=["198.51.100.112", "198.51.100.0/24", "fd00::/8"])
    assert c.wan_sources == ["198.51.100.112/32", "198.51.100.0/24", "fd00::/8"]
    assert c.wan_sources_plain == "198.51.100.112/32, 198.51.100.0/24, fd00::/8"


@pytest.mark.parametrize("bad", [[], "all", "ANY", True, 5, "198.51.100.0/24", ["198.51.100.300"], [5],
                                 ["198.51.100.5/24"], ["198.51.100.0/24%eth0"], [" 198.51.100.0/24"], ["any"]])
def test_wan_sources_rejects_anything_else(tmp_path, bad):
    with pytest.raises(ConfigError, match="wan_sources"):
        cfg_with(tmp_path, wan_sources=bad)


@pytest.mark.parametrize("bad", ["true", "false", 1, "yes"])
def test_wan_status_page_must_be_a_real_boolean(tmp_path, bad):
    with pytest.raises(ConfigError, match="wan_status_page"):
        cfg_with(tmp_path, wan_status_page=bad)


def test_wan_settings_need_sane_ports(tmp_path):
    with pytest.raises(ConfigError, match="tcp_ports"):
        cfg_with(tmp_path, wan_sources="any", tcp_ports=[])
    for on in ({"wan_sources": "any"}, {"wan_status_page": True}):
        with pytest.raises(ConfigError, match="web_port"):
            cfg_with(tmp_path, tcp_ports=[22, 8080], web_port=8080, **on)
    cfg_with(tmp_path, tcp_ports=[22, 8080], web_port=8080)  # still accepted with WAN access off


# ---------------------------------------------------------------- protected WAN rules

def nft(tmp_path, **admin):
    return compile_nft(Policy(), cfg_with(tmp_path, **admin))


def wan_lines(text):
    return [l.strip() for l in text.splitlines() if "from WAN" in l]


def real_nft_check(text, tmp_path):
    """Syntax-check a ruleset with the real nft, the way tests/test_fwagent.py does."""
    if not shutil.which("nft"):
        pytest.skip("nft not installed")
    f = tmp_path / "check.nft"
    f.write_text(text)
    res = subprocess.run(["nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if "Operation not permitted" in res.stderr:
        pytest.skip("nft needs root here")
    assert res.returncode == 0, res.stderr


def test_no_wan_rules_by_default(tmp_path):
    assert wan_lines(nft(tmp_path)) == []


def test_wan_ssh_any_opens_only_the_admin_ports(tmp_path):
    assert wan_lines(nft(tmp_path, wan_sources="any", tcp_ports=[22, 2222])) == [
        'iifname "eth0" ip daddr != 192.168.10.1 tcp dport { 22, 2222 } accept comment "protected: admin SSH from WAN"',
        'iifname "eth0" meta nfproto ipv6 tcp dport { 22, 2222 } accept comment "protected: admin SSH from WAN"']


def test_wan_ssh_never_accepts_the_lan_address(tmp_path):
    for admin in ({"wan_sources": "any"}, {"wan_sources": ["198.51.100.0/24"]}):
        v4 = [l for l in wan_lines(nft(tmp_path, **admin)) if "SSH" in l and "ip6" not in l and "ipv6" not in l]
        assert v4 and all("ip daddr != 192.168.10.1" in l for l in v4)


def test_wan_ssh_list_is_limited_to_those_addresses(tmp_path):
    assert wan_lines(nft(tmp_path, wan_sources=["198.51.100.0/24", "198.51.100.0/25", "198.51.100.0/24"])) == [
        'iifname "eth0" ip daddr != 192.168.10.1 ip saddr { 198.51.100.0/24 } tcp dport { 22 } accept comment "protected: admin SSH from WAN"']
    assert wan_lines(nft(tmp_path, wan_sources=["fd00::/8"])) == [
        'iifname "eth0" ip6 saddr { fd00::/8 } tcp dport { 22 } accept comment "protected: admin SSH from WAN"']


def test_wan_status_page_rule_is_separate_and_ipv4_only(tmp_path):
    assert wan_lines(nft(tmp_path, wan_status_page=True)) == [
        'iifname "eth0" meta nfproto ipv4 tcp dport 8080 accept comment "protected: status page from WAN"']


def test_lan_admin_rule_and_default_output_are_unchanged(tmp_path):
    plain, both = nft(tmp_path), nft(tmp_path, wan_sources="any", wan_status_page=True)
    keep = lambda text: [l for l in text.splitlines() if "from WAN" not in l and "new-ssh-wan" not in l]
    assert keep(both) == keep(plain)
    assert [l for l in both.splitlines() if "admin access from LAN" in l] == [l for l in plain.splitlines() if "admin access from LAN" in l]


def test_wan_rules_pass_real_nft_check(tmp_path):
    real_nft_check(nft(tmp_path, wan_sources=["198.51.100.0/24", "198.51.100.0/25", "fd00::/8"], wan_status_page=True), tmp_path)
    real_nft_check(nft(tmp_path, wan_sources="any"), tmp_path)


# ---------------------------------------------------------------- settings in force are fixed at init

def edit_config(cfg_file, raw, **admin):
    """The admin edits config.yaml (without running fw-agent init)."""
    cfg_file.write_text(yaml.safe_dump({**raw, "admin": {**raw.get("admin", {}), **admin}}))


def nft_loads(eng):
    return [c for c in eng.sys.log if c[:2] == ["nft", "-f"]]


def record(eng):
    return json.loads((eng.store.dir / "init-confirmed").read_text())["admin"]


def test_init_records_the_admin_settings(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    assert record(eng) == {"wan_if": "eth0", "lan_if": "eth1", "lan_address": "192.168.10.1/24",
                           "admin_tcp_ports": [22], "web_port": 8080,
                           "wan_sources": ["0.0.0.0/0", "::/0"], "wan_status_page": False,
                           "tunnel_account": None, "tunnel_uid": None}
    wa = eng.status()["wan_admin"]
    assert (wa["ssh_sources"], wa["status_page"], wa["config_differs"]) == ("any address", False, False)


def test_status_reports_no_wan_access_by_default(tmp_path):
    eng, _, _ = _confirmed_engine(tmp_path)
    assert eng.status()["wan_admin"] == {"ssh_sources": None, "status_page": False,
                                         "config_differs": False, "ssh_problem": None,
                                         "tunnel_account": None, "tunnel_problem": None}


def test_an_ordinary_change_cannot_switch_wan_access_on(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    edit_config(cfg_file, raw, wan_sources="any")          # edited, no init yet
    prop = eng.propose([NTP], "ntp")                        # proposed AFTER the edit
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="fw-agent init"):
        eng.apply(prop["id"], approved_by="t")
    assert not nft_loads(eng)
    assert "from WAN" not in Path(eng.config.nft_path).read_text()
    wa = eng.status()["wan_admin"]
    assert wa["config_differs"] is True and wa["ssh_sources"] is None


def test_an_ordinary_change_cannot_switch_wan_access_off(tmp_path):
    eng, cfg_file, raw = wan_gateway(tmp_path, admin={"wan_sources": "any", "wan_status_page": True})
    cfg_file.write_text(yaml.safe_dump({**raw, "admin": {}}))
    prop = eng.propose([NTP], "ntp")
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="wan_sources.*fw-agent init|fw-agent init"):
        eng.apply(prop["id"], approved_by="t")
    assert not nft_loads(eng)
    assert "admin SSH from WAN" in Path(eng.config.nft_path).read_text()
    assert eng.status()["wan_admin"]["ssh_sources"] == "any address"


def test_changing_admin_ports_also_needs_init(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    edit_config(cfg_file, raw, tcp_ports=[2222])
    with pytest.raises(EngineError, match="tcp_ports"):
        eng.apply(eng.propose([NTP], "ntp")["id"], approved_by="t")


def test_repair_is_refused_too(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    e = eng.apply(eng.propose([NTP], "ntp")["id"], approved_by="t")
    eng.store.update_history(e["id"], status="needs_repair")
    edit_config(cfg_file, raw, wan_status_page=True)
    eng.sys.log.clear()
    with pytest.raises(EngineError, match="fw-agent init"):
        eng.repair()
    assert not nft_loads(eng)


def test_init_switches_to_the_new_settings(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    eng.sys.addrs["eth0"] = "203.0.113.7"
    edit_config(cfg_file, raw, wan_sources=["198.51.100.0/24"])
    kind, nonce = eng.activate_initial()
    assert kind == "reload" and record(eng)["wan_sources"] is None   # not in force until confirmed
    assert eng.confirm_initial(nonce=nonce)
    assert record(eng)["wan_sources"] == ["198.51.100.0/24"] and eng.is_activated()
    assert not (eng.store.dir / "init-pending").exists()
    assert eng.status()["wan_admin"]["config_differs"] is False
    apply_ok(eng, [NTP])                                             # ordinary changes work again


def test_declined_reinit_keeps_the_old_record(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    eng.sys.addrs["eth0"] = "203.0.113.7"
    edit_config(cfg_file, raw, wan_sources="any")
    _, nonce = eng.activate_initial()
    assert eng.deactivate_initial(nonce=nonce)
    assert record(eng)["wan_sources"] is None and eng.is_activated()
    assert eng.status()["wan_admin"]["config_differs"] is True


def test_power_cut_before_confirmation_keeps_the_old_record(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    eng.sys.addrs["eth0"] = "203.0.113.7"
    edit_config(cfg_file, raw, wan_sources="any")
    eng.activate_initial()                                           # ...and the gateway loses power
    eng.boot_recover()
    assert record(eng)["wan_sources"] is None and eng.is_activated()
    assert "from WAN" not in Path(eng.config.nft_path).read_text()


def test_install_without_a_record(tmp_path):
    eng, cfg_file, raw = _confirmed_engine(tmp_path)
    (eng.store.dir / "init-confirmed").write_text("x")              # as written by versions before 0.1.8
    assert eng._confirmed_admin() is None
    apply_ok(eng, [NTP])                                             # fine while WAN access is off
    edit_config(cfg_file, raw, wan_sources="any")
    with pytest.raises(EngineError, match="fw-agent init"):
        eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")


def test_off_removes_the_record(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.switch_off()
    assert not (eng.store.dir / "init-confirmed").exists() and eng._confirmed_admin() is None
    assert eng.status()["wan_admin"]["ssh_sources"] is None


# ---------------------------------------------------------------- password guard

def wan_gateway(tmp_path, **extra):
    """A gateway switched on the real way, with an address on its WAN port and (by default) SSH
    from the WAN port switched on."""
    extra.setdefault("admin", {"wan_sources": "any"})
    tmp_path.mkdir(parents=True, exist_ok=True)
    cfg, raw = make_cfg(tmp_path, **extra)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw))
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem(), config_path=cfg_file)
    eng.sys.addrs["eth0"] = "203.0.113.7"
    eng._start_watchdog = lambda change_id, nonce="": None
    _, nonce = eng.activate_initial()
    assert eng.confirm_initial(nonce=nonce)
    return eng, cfg_file, raw


def sshd_specs(eng):
    return [c[3] for c in eng.sys.log if c[:3] == ["sshd", "-T", "-C"]]


def refused_apply(eng, match):
    prop = eng.propose([YT], "yt")
    before = eng.store.history()
    eng.sys.log.clear()
    with pytest.raises(EngineError, match=match):
        eng.apply(prop["id"], approved_by="t")
    assert not nft_loads(eng) and eng.store.history() == before


def test_wan_ssh_is_refused_while_passwords_work_there(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.sshd["passwordauthentication"] = "yes"
    refused_apply(eng, "PasswordAuthentication no")


@pytest.mark.parametrize("key", ["kbdinteractiveauthentication", "hostbasedauthentication",
                                 "gssapiauthentication", "permitemptypasswords"])
def test_other_ways_in_without_a_key_are_refused_too(tmp_path, key):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.sshd[key] = "yes"
    refused_apply(eng, key)


def test_wan_ssh_is_refused_when_the_ssh_server_cannot_be_asked(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.sshd = None
    refused_apply(eng, "could not check")
    eng.sys.sshd = {}
    refused_apply(eng, "PasswordAuthentication no")       # an answer without the settings is not a pass
    eng.sys.missing = ("sshd",)
    refused_apply(eng, "could not be checked")


def test_wan_ssh_is_refused_when_the_running_server_was_not_reloaded(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.sshd_live = "publickey,password"
    refused_apply(eng, "systemctl reload ssh")
    eng.sys.sshd_live = None
    refused_apply(eng, "could not check the running SSH server")


def test_first_activation_is_refused_too(tmp_path):
    cfg, _ = make_cfg(tmp_path, admin={"wan_sources": "any"})
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem())
    eng.sys.sshd["passwordauthentication"] = "yes"
    with pytest.raises(EngineError, match="PasswordAuthentication no"):
        eng.activate_initial()
    assert not (eng.store.dir / "init-pending").exists() and not nft_loads(eng)


def test_guard_probes_both_families_real_and_stand_in_addresses(tmp_path):
    eng, _, _ = wan_gateway(tmp_path, admin={"wan_sources": ["198.51.100.0/24", "fd00::/8"], "tcp_ports": [22, 2222]})
    eng.sys.addrs6["eth0"] = ["2001:db8:1::7", "fe80::1"]
    eng.sys.log.clear()
    eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    specs = set(sshd_specs(eng))
    for laddr, clients in (("203.0.113.7", ("192.0.2.1", "198.51.100.0")), ("192.0.2.2", ("192.0.2.1", "198.51.100.0")),
                           ("2001:db8:1::7", ("2001:db8::1", "fd00::")), ("2001:db8::2", ("2001:db8::1", "fd00::"))):
        for client in clients:
            for port in (22, 2222):
                assert f"user=root,host=fwagent-check,addr={client},laddr={laddr},lport={port}" in specs
    assert not [s for s in specs if "fe80" in s]
    live = sorted((c[-1], c[c.index("-p") + 1]) for c in eng.sys.log if c[0] == "ssh")
    assert live == sorted((f"fwagent-check@{a}", p) for a in ("203.0.113.7", "2001:db8:1::7") for p in ("22", "2222"))
    assert all("PreferredAuthentications=none" in c and "BatchMode=yes" in c for c in eng.sys.log if c[0] == "ssh")


def test_wan_ssh_is_refused_while_the_wan_port_has_no_address(tmp_path):
    # Code review finding 2: with no address there is no running server to ask, and the settings on
    # disk prove nothing until the server has been reloaded. So this is "could not check".
    eng, _, _ = wan_gateway(tmp_path)
    del eng.sys.addrs["eth0"]
    refused_apply(eng, "has no address")
    assert any("laddr=192.0.2.2" in s for s in sshd_specs(eng)) and any("laddr=2001:db8::2" in s for s in sshd_specs(eng))
    assert eng.status()["wan_admin"]["ssh_problem"] is None          # looking at the status reads settings only


def test_unreadable_wan_addresses_refuse(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.addr_fail = {"eth0"}
    refused_apply(eng, "could not read the addresses")


def test_guard_never_changes_the_ssh_server(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    apply_ok(eng, [YT])
    assert not [c for c in eng.sys.log if c[0] == "systemctl" and any(x in c for x in ("ssh", "sshd", "ssh.service"))]


def test_ssh_server_is_not_asked_when_wan_ssh_is_off(tmp_path):
    eng, _, _ = wan_gateway(tmp_path, admin={})
    apply_ok(eng, [YT])
    assert not [c for c in eng.sys.log if c[0] in ("sshd", "ssh")]
    assert eng.status()["wan_admin"]["ssh_problem"] is None


def test_status_warns_using_the_settings_in_force(tmp_path):
    eng, cfg_file, raw = wan_gateway(tmp_path)
    edit_config(cfg_file, raw, tcp_ports=[2222])                     # edited, not in force
    yes = dict(eng.sys.sshd, passwordauthentication="yes")
    eng.sys.sshd_for = lambda spec: yes if spec.endswith("lport=22") else eng.sys.sshd
    eng.sys.log.clear()
    assert "passwordauthentication" in eng.status()["wan_admin"]["ssh_problem"]
    assert not [c for c in eng.sys.log if c[0] == "ssh"]             # looking never knocks on the running server
    eng.sys.sshd_for = lambda spec: yes if spec.endswith("lport=2222") else eng.sys.sshd
    assert eng.status()["wan_admin"]["ssh_problem"] is None
    assert "admin SSH from WAN" in Path(eng.config.nft_path).read_text()   # a warning never closes the port


def passwords_for(eng, account):
    """The SSH server's settings let `account` (and only it) in with a password, as a
    `Match User <account>` block would."""
    yes = dict(eng.sys.sshd, passwordauthentication="yes")
    eng.sys.sshd_for = lambda spec: yes if spec.startswith(f"user={account},") else eng.sys.sshd


def test_a_password_exception_for_one_account_is_refused(tmp_path):
    # The check used to ask only about root, so `Match User admin` + `PasswordAuthentication yes`
    # went unnoticed. Every person's account is asked about now.
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.accounts = [("root", 0), ("alice", 1000), ("admin", 1001)]
    passwords_for(eng, "admin")
    refused_apply(eng, "account admin")
    assert "account admin" in eng.status()["wan_admin"]["ssh_problem"]


def test_every_persons_account_and_root_are_asked_about(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.accounts = [("daemon", 1), ("www-data", 33), ("alice", 1000), ("admin", 1001), ("nobody", 65534)]
    eng.sys.log.clear()
    apply_ok(eng, [YT])
    asked = {s.split(",")[0] for s in sshd_specs(eng)}
    assert asked == {"user=root", "user=alice", "user=admin"}      # root even though it's not listed
    for spec in [s for s in sshd_specs(eng) if s.startswith("user=root,")]:
        assert spec.replace("user=root,", "user=admin,") in sshd_specs(eng)   # same connections for each


def test_which_user_numbers_are_asked_about(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.accounts = [("sys999", 999), ("p1000", 1000), ("p65533", 65533), ("nobody", 65534),
                        ("domain-user", 1500001)]
    eng.sys.log.clear()
    apply_ok(eng, [YT])
    assert {s.split(",")[0] for s in sshd_specs(eng)} == {"user=root", "user=p1000", "user=p65533", "user=domain-user"}


def test_ssh_server_failing_for_one_account_is_could_not_check(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.accounts = [("root", 0), ("admin", 1001)]
    eng.sys.sshd_for = lambda spec: None if spec.startswith("user=admin,") else eng.sys.sshd
    refused_apply(eng, "could not check")


def test_system_accounts_are_not_asked_about(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.accounts = [("root", 0), ("www-data", 33), ("nobody", 65534)]
    passwords_for(eng, "www-data")
    apply_ok(eng, [YT])
    assert eng.status()["wan_admin"]["ssh_problem"] is None


def test_an_account_name_that_cannot_be_asked_about_is_could_not_check(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.accounts = [("root", 0), ("bad,name", 1002)]
    refused_apply(eng, "could not check")


def test_unreadable_accounts_are_could_not_check(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.accounts = None
    refused_apply(eng, "could not list the accounts")


# ---------------------------------------------------------------- counting new SSH logins

def test_new_ssh_logins_are_counted_before_they_are_accepted(tmp_path):
    lines = [l.strip() for l in nft(tmp_path, wan_sources=["198.51.100.0/24"]).splitlines()]
    for side, accept in (("lan", "admin access from LAN"), ("wan", "admin SSH from WAN")):
        count = next(i for i, l in enumerate(lines) if f'"fwagent:new-ssh-{side}"' in l)
        assert "tcp flags & (syn | ack) == syn counter" in lines[count] and "accept" not in lines[count]
        assert accept in lines[count + 1]
    wan = next(l for l in lines if "new-ssh-wan" in l)
    assert wan.startswith('iifname "eth0" ip daddr != 192.168.10.1 ip saddr { 198.51.100.0/24 } tcp dport { 22 } tcp flags')
    lan = next(l for l in lines if "new-ssh-lan" in l)
    assert lan.startswith('iifname "eth1" tcp dport { 22 } tcp flags')


def test_counting_lines_never_include_the_web_port(tmp_path):
    for l in nft(tmp_path, wan_sources="any", wan_status_page=True).splitlines():
        if "new-ssh" in l:
            assert "8080" not in l


def test_one_wan_counting_line_per_family_and_none_when_off(tmp_path):
    assert len([l for l in nft(tmp_path, wan_sources="any").splitlines() if "new-ssh-wan" in l]) == 2
    assert not [l for l in nft(tmp_path).splitlines() if "new-ssh-wan" in l]
    assert len([l for l in nft(tmp_path).splitlines() if "new-ssh-lan" in l]) == 1


def test_counting_lines_pass_real_nft_check(tmp_path):
    real_nft_check(nft(tmp_path, wan_sources=["198.51.100.0/24", "fd00::/8"]), tmp_path)


def test_engine_reads_the_counts(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    assert eng._new_ssh_logins() == {"lan": 0, "wan": 0}
    eng.sys.new_ssh = {"lan": 0, "wan": 2}
    assert eng._new_ssh_logins() == {"lan": 0, "wan": 2}
    eng.sys.new_ssh = None
    assert eng._new_ssh_logins() is None


# ---------------------------------------------------------------- init from a WAN session

import argparse

from fwagent import cli
from fwagent.cli import admin_path_problem, session_side, ssh_client_ip, ssh_connection


def wan_side_engine(tmp_path, **admin):
    cfg = cfg_with(tmp_path, **admin)
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem())
    eng.sys.route_dev = "eth0"                      # the client is reached through the WAN port
    eng.sys.addrs["eth0"] = "203.0.113.40"
    eng._start_watchdog = lambda change_id, nonce="": None
    return eng


def from_wan(tmp_path, client="198.51.100.112", server="203.0.113.40", port=22, **admin):
    return admin_path_problem(wan_side_engine(tmp_path, **admin), client, (client, 40000, server, port))


def test_init_from_the_wan_side_is_allowed_when_wan_ssh_covers_the_session(tmp_path):
    assert from_wan(tmp_path, wan_sources="any") is None
    assert from_wan(tmp_path, wan_sources=["198.51.100.0/24"]) is None
    assert from_wan(tmp_path, client="fd00::5", server="fd00::1", wan_sources=["fd00::/8"]) is None


def test_init_from_the_wan_side_is_refused_otherwise(tmp_path):
    assert "LAN" in from_wan(tmp_path)                                    # WAN SSH off: as before
    assert "wan_sources" in from_wan(tmp_path, client="10.0.0.5", wan_sources=["198.51.100.0/24"])
    assert "wan_sources" in from_wan(tmp_path, client="fd00::5", wan_sources=["198.51.100.0/24"])
    assert "wan_sources" in from_wan(tmp_path, client="198.51.100.5", wan_sources=["fd00::/8"])
    assert "tcp_ports" in from_wan(tmp_path, port=2222, wan_sources="any")
    assert "LAN address" in from_wan(tmp_path, server="192.168.10.1", wan_sources="any")


def test_init_without_connection_details_is_refused_from_the_wan_side(tmp_path):
    eng = wan_side_engine(tmp_path, wan_sources="any")
    assert admin_path_problem(eng, "198.51.100.112") is not None
    assert admin_path_problem(eng, "198.51.100.112", None) is not None


def test_lan_and_console_sessions_are_unaffected(tmp_path):
    eng = wan_side_engine(tmp_path, wan_sources="any")
    assert admin_path_problem(eng, None) is None                         # console
    eng.sys.route_dev = "eth1"
    assert admin_path_problem(eng, "192.168.10.50", ("192.168.10.50", 4, "192.168.10.1", 22)) is None


@pytest.mark.parametrize("value,expected", [
    ("198.51.100.112 29476 203.0.113.40 22", ("198.51.100.112", 29476, "203.0.113.40", 22)),
    ("fd00::5 1 fd00::1 2222", ("fd00::5", 1, "fd00::1", 2222)),
    ("x y", None), ("a b c d", None), ("198.51.100.112 x 203.0.113.40 22", None),
    ("198.51.100.112 1 203.0.113.40 99999", None), ("", None)])
def test_ssh_connection_parsing(monkeypatch, value, expected):
    monkeypatch.setenv("SSH_CONNECTION", value)
    assert ssh_connection() == expected


def test_client_ip_still_comes_from_the_session(monkeypatch):
    monkeypatch.setenv("SSH_CONNECTION", "198.51.100.112 29476 203.0.113.40 22")
    assert ssh_client_ip() == "198.51.100.112"


def test_session_side(monkeypatch, tmp_path):
    # Code review finding 5: the side is the port the client is reached through, not the address
    # it connected to (a LAN client can connect to the gateway's WAN address).
    eng = wan_side_engine(tmp_path)
    for value, dev, side in (("192.168.10.50 1 192.168.10.1 22", "eth1", "lan"),
                             ("198.51.100.112 1 203.0.113.40 22", "eth0", "wan"),
                             ("192.168.10.50 1 203.0.113.40 22", "eth1", "lan"),
                             ("198.51.100.112 1 203.0.113.40 22", "tun0", "unknown"),
                             ("garbage", "eth0", "unknown")):
        eng.sys.route_dev = dev
        monkeypatch.setattr(cli, "ssh_connection", lambda v=value: ssh_connection_from(v))
        assert session_side(eng) == side, (value, dev)
    eng.sys.fail.append((["ip", "-j", "route", "get"], 1))
    monkeypatch.setattr(cli, "ssh_connection", lambda: ("198.51.100.112", 1, "203.0.113.40", 22))
    assert session_side(eng) == "unknown"                            # the route could not be looked up


def ssh_connection_from(value):
    import os
    old = os.environ.get("SSH_CONNECTION")
    os.environ["SSH_CONNECTION"] = value
    try:
        return ssh_connection()
    finally:
        if old is None:
            del os.environ["SSH_CONNECTION"]
        else:
            os.environ["SSH_CONNECTION"] = old


def test_wan_init_asks_for_a_new_ssh_connection_not_the_page(tmp_path, monkeypatch, capsys):
    eng = wan_side_engine(tmp_path, wan_sources="any")
    conn = ("198.51.100.112", 40000, "203.0.113.40", 22)
    monkeypatch.setattr(cli, "ssh_connection", lambda: conn)
    monkeypatch.setattr(cli, "ssh_client_ip", lambda: conn[0])
    monkeypatch.setattr(cli, "ask_word", lambda question, word: False)
    assert cli.cmd_init(eng, argparse.Namespace(force=False)) == 1
    out = capsys.readouterr().out
    assert "the same way you are connected now" in out and "http://" not in out
    assert "SSH key from the WAN port eth0 (any address)" in out
    assert not eng.is_activated()                                         # declined, so undone


# ---------------------------------------------------------------- view-only status page

import base64
import socket
import threading
import time

from fwagent import web
from fwagent.web import hash_password, listeners, make_server, render_overview

from test_review_fixes import _serve

AUTH = "Basic " + base64.b64encode(b"admin:pw").decode()
MUTATING = ({"nft", "conntrack", "sysctl"}, {"restart", "reload", "enable", "disable", "start", "stop"})


def mutating_commands(eng):
    return [c for c in eng.sys.log if (c[0] == "nft" and c[1:2] in (["-f"], ["delete"], ["add"]))
            or c[0] == "conntrack" or (c[0] == "sysctl" and "-w" in c)
            or (c[0] == "systemctl" and c[1] in MUTATING[1])]


def state_snapshot(eng):
    return {f.name: f.read_bytes() for f in sorted(eng.store.dir.rglob("*")) if f.is_file() and f.name != ".lock"}


def test_no_page_offers_a_way_to_change_anything(tmp_path):
    eng, req, origin = _serve(tmp_path)
    done = apply_ok(eng, [YT])
    prop = eng.propose([NTP], "ntp", via="chat")
    for path in ("/", "/history", "/blocked", "/raw", "/firewall", f"/proposal/{prop['id']}"):
        status, body, r = req("GET", path)
        assert status == 200 and "<form" not in body and "<button" not in body, path
        assert "form-action 'self'" in r.getheader("Content-Security-Policy")
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "BREW"):
        for path in ("/", f"/approve/{prop['id']}", f"/undo/{done['id']}", f"/discard/{prop['id']}"):
            status, body, r = req(method, path, origin)
            assert status == 405 and r.getheader("Allow") == "GET" and "view-only" in body, (method, path)
    status, body, r = req("HEAD", "/", origin)
    assert status == 405 and r.getheader("Allow") == "GET" and body == ""
    assert [p["id"] for p in eng.open_proposals()] == [prop["id"]]
    assert [r.id for r in eng.policy().rules] == ["youtube"]


def test_viewing_pages_changes_no_state(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "_recovery_loop", lambda engine, every=10: None)   # only the page is under test
    eng, req, _ = _serve(tmp_path)
    apply_ok(eng, [YT])
    late = eng.apply(eng.propose([NTP], "ntp")["id"], approved_by="t")
    eng.store.update_history(late["id"], confirm_by="2000-01-01T00:00:00+00:00")   # long past its deadline
    before = state_snapshot(eng)
    eng.sys.log.clear()
    for path in ("/", "/history", "/blocked", "/raw", "/rule/youtube", f"/proposal/{late['id']}", "/nope"):
        req("GET", path)
    assert state_snapshot(eng) == before and mutating_commands(eng) == []
    assert eng.pending_change()["id"] == late["id"]


def test_page_views_do_not_change_the_recovery_loops_settings(tmp_path):
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
    cfg, raw = make_cfg(tmp_path, admin={"web_port": port, "web_password_hash": hash_password("pw")})
    raw["network"]["lan_address"] = "127.0.0.1/8"
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw))
    from fwagent.config import load_config
    eng = Engine(load_config(cfg_file), Store(cfg.state_dir), FakeSystem(), config_path=cfg_file)
    server = make_server(eng, "127.0.0.1", port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        raw["rollback_seconds"] = 90
        cfg_file.write_text(yaml.safe_dump(raw))
        status, _, _ = http_get(port, "127.0.0.1", "/")
        assert status == 200
        assert server.engine is not eng and eng.config.rollback_seconds == 60
    finally:
        server.shutdown(); server.server_close()


def test_overview_shows_wan_access_and_its_warnings(tmp_path):
    eng, _, _ = _confirmed_engine(tmp_path)
    st = eng.status()
    assert "Admin access from the WAN side" not in render_overview(st)
    st["wan_admin"] = {"ssh_sources": "198.51.100.0/24", "status_page": True, "config_differs": True,
                       "ssh_problem": "<b>passwords</b> still work"}
    html = render_overview(st)
    # the access itself is for the owner (Settings); the overview keeps only the warnings
    assert "Admin access from the WAN side" not in html and "198.51.100.0/24" not in html
    assert "not key-only" in html and "&lt;b&gt;passwords&lt;/b&gt; still work" in html and "<b>passwords" not in html
    assert "not in force yet" in html


# ---------------------------------------------------------------- status page on the WAN side

def http_get(port, connect, path, host="auto", auth=AUTH, version="1.1", extra=b""):
    """A GET over a plain socket, so the test decides exactly which Host header is sent."""
    lines = [f"GET {path} HTTP/{version}".encode()]
    if host is not None:
        lines.append(f"Host: {connect}:{port}".encode() if host == "auto" else f"Host: {host}".encode())
    if auth:
        lines.append(f"Authorization: {auth}".encode())
    lines.append(b"Connection: close")
    with socket.create_connection((connect, port), timeout=5) as s:
        s.sendall(b"\r\n".join(lines) + b"\r\n" + extra + b"\r\n")
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    return int(head.split()[1]), head.decode(), body.decode()


def page(tmp_path, wan=False, activated=True, table=True, record=True, record_port=None):
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
    cfg, _ = make_cfg(tmp_path, admin={"web_port": port, "web_password_hash": hash_password("pw"),
                                       "wan_status_page": True})
    cfg.lan_address = "127.0.0.1/8"
    eng = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    if activated:
        admin = dict(eng._admin_settings(), web_port=record_port or port)
        (eng.store.dir / "init-confirmed").write_text(json.dumps({"admin": admin}) if record else "x")
    eng.sys.table = table
    connect = "127.0.0.2" if wan else "127.0.0.1"
    server = make_server(eng, connect, port, wan=wan)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    get = lambda path="/", **kw: http_get(port, connect, path, **kw)
    get.port, get.eng, get.server = port, eng, server
    return get


def test_listeners_follow_the_setting(tmp_path):
    assert listeners(cfg_with(tmp_path)) == [("192.168.10.1", "eth1", False)]
    assert listeners(cfg_with(tmp_path, wan_status_page=True)) == [("192.168.10.1", "eth1", False), ("0.0.0.0", "eth0", True)]


def test_both_listeners_start_together_on_one_port(tmp_path):
    others = [name for _, name in socket.if_nameindex() if name != "lo"]
    if not others:
        pytest.skip("this machine has no second network port")
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
    eng = Engine(cfg_with(tmp_path), Store(tmp_path / "s"), FakeSystem())
    servers = []
    try:
        try:
            servers.append(make_server(eng, "127.0.0.1", port, device="lo"))
            servers.append(make_server(eng, "0.0.0.0", port, device=others[0], wan=True))
        except PermissionError:
            pytest.skip("tying a listener to a network port needs more rights here")
        assert [s.device for s in servers] == ["lo", others[0]] and servers[1].wan
    finally:
        for s in servers:
            s.server_close()


def test_wan_page_answers_only_while_the_firewall_protects_it(tmp_path):
    assert page(tmp_path / "ok", wan=True)()[0] == 200
    for n, off in enumerate(({"activated": False}, {"table": False}, {"record": False}, {"record_port": 9})):
        status, _, body = page(tmp_path / f"off{n}", wan=True, **off)()
        assert status == 503 and "<" not in body and "not available" in body, off
    get = page(tmp_path / "offp", wan=True)
    (get.eng.store.dir / "off-pending").write_text("x")                 # an unfinished switch-off
    assert get()[0] == 503
    get = page(tmp_path / "unk", wan=True)
    get.eng.sys.fail.append((["nft", "list", "tables"], 99))            # "could not check" is not "loaded"
    assert get()[0] == 503


def test_lan_page_still_works_while_the_gateway_is_off(tmp_path):
    assert page(tmp_path, activated=False, table=False)()[0] == 200


def test_host_must_name_the_address_the_request_arrived_at(tmp_path):
    get = page(tmp_path, wan=True)
    assert get(host=f"127.0.0.2:{get.port}")[0] == 200
    assert get(host=f"127.0.0.1:{get.port}")[0] == 421                  # the LAN address, arriving elsewhere
    assert get(host=f"evil.example:{get.port}")[0] == 421
    assert get(host="127.0.0.2")[0] == 421                              # no port
    assert get(host=None)[0] == 421
    assert get(host=None, version="1.0")[0] == 421
    assert get(extra=b"Host: evil.example\r\n")[0] == 421               # two Host headers
    status, _, body = get(host="x")
    assert f"http://127.0.0.2:{get.port}/" in body


def test_wan_page_still_needs_the_login(tmp_path):
    get = page(tmp_path, wan=True)
    assert get(auth=None)[0] == 401
    assert get(auth="Basic " + base64.b64encode(b"admin:wrong").decode())[0] == 401


# ---------------------------------------------------------------- lockout test

def applied(tmp_path, side="wan", origin="human", **extra):
    """A change that has just gone live from the given side and is waiting to be kept."""
    eng, cfg_file, raw = wan_gateway(tmp_path, **extra)
    change = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t", origin=origin, side=side)
    eng.sys.new_ssh = {"lan": 0, "wan": 0}                 # loading the rules restarts the counts
    return eng, change["id"], cfg_file, raw


def entry(eng, change_id):
    return next(e for e in eng.store.history() if e["id"] == change_id)


def test_apply_records_who_applied_and_from_which_side(tmp_path):
    eng, change_id, _, _ = applied(tmp_path, side="wan", origin="human")
    assert (entry(eng, change_id)["applied_origin"], entry(eng, change_id)["applied_side"]) == ("human", "wan")
    eng2, cid2, _, _ = applied(tmp_path / "b", side="<script>")
    assert entry(eng2, cid2)["applied_side"] == "unknown"


def test_change_is_kept_once_a_new_login_has_come_through(tmp_path):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.new_ssh["wan"] = 1
    assert eng.confirm(change_id, lockout_test=True) == "kept"
    e = entry(eng, change_id)
    assert e["status"] == "confirmed" and e["kept_by"] == "lockout test" and e["new_logins"] == 1
    assert eng.confirm(change_id, lockout_test=True) == "already kept"


def test_no_new_login_means_not_kept_yet(tmp_path):
    eng, change_id, _, _ = applied(tmp_path)
    with pytest.raises(EngineError, match="No new SSH login has come in through the WAN port"):
        eng.confirm(change_id, lockout_test=True)
    assert entry(eng, change_id)["status"] == "pending_confirm" and [r.id for r in eng.policy().rules] == ["youtube"]
    eng.sys.new_ssh["wan"] = 1
    assert eng.confirm(change_id, lockout_test=True) == "kept"   # trying again after logging in works


def test_a_login_on_the_other_side_does_not_count(tmp_path):
    eng, change_id, _, _ = applied(tmp_path, side="wan")
    eng.sys.new_ssh = {"lan": 3, "wan": 0}
    with pytest.raises(EngineError, match="WAN port"):
        eng.confirm(change_id, lockout_test=True)
    eng2, cid2, _, _ = applied(tmp_path / "b", side="lan")
    eng2.sys.new_ssh = {"lan": 0, "wan": 3}
    with pytest.raises(EngineError, match="LAN port"):
        eng2.confirm(cid2, lockout_test=True)
    eng2.sys.new_ssh["lan"] = 1
    assert eng2.confirm(cid2, lockout_test=True) == "kept"


@pytest.mark.parametrize("wan_on,needs", [(True, "wan"), (False, "lan")])
def test_unknown_side_needs_a_login_on_the_main_admin_side(tmp_path, wan_on, needs):
    eng, change_id, _, _ = applied(tmp_path, side="unknown", admin={"wan_sources": "any"} if wan_on else {})
    other = "lan" if needs == "wan" else "wan"
    eng.sys.new_ssh[other] = 5
    with pytest.raises(EngineError, match=f"{needs.upper()} port"):
        eng.confirm(change_id, lockout_test=True)
    eng.sys.new_ssh[needs] = 1
    assert eng.confirm(change_id, lockout_test=True) == "kept"


def test_unreadable_counts_do_not_keep_the_change(tmp_path):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.new_ssh = None
    with pytest.raises(EngineError, match="No new SSH login"):
        eng.confirm(change_id, lockout_test=True)
    assert entry(eng, change_id)["status"] == "pending_confirm"


def test_change_is_undone_when_the_rules_are_not_loaded(tmp_path):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.new_ssh["wan"] = 1
    eng.sys.table = False
    with pytest.raises(EngineError, match="undone"):
        eng.confirm(change_id, lockout_test=True)
    e = entry(eng, change_id)
    assert e["status"] == "rolled_back" and "lockout test" in e["rollback_reason"] and eng.policy().rules == []


@pytest.mark.parametrize("listening", [[], None, [("127.0.0.1", 22, "sshd")], [("[::1]", 22, "sshd")],
                                       [("0.0.0.0", 22, "nginx")], [("0.0.0.0", 2222, "sshd")],
                                       [("192.168.10.1", 22, "sshd")]])
def test_change_is_undone_unless_the_ssh_server_listens_for_that_side(tmp_path, listening):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.new_ssh["wan"] = 1
    eng.sys.listeners = listening
    with pytest.raises(EngineError, match="undone"):
        eng.confirm(change_id, lockout_test=True)
    assert entry(eng, change_id)["status"] == "rolled_back" and eng.policy().rules == []


@pytest.mark.parametrize("listening", [[("192.168.10.1", 22, "sshd")], [("*", 22, "sshd")], [("0.0.0.0", 22, "sshd")]])
def test_ssh_server_listening_for_the_lan_side_is_enough_for_a_lan_change(tmp_path, listening):
    eng, change_id, _, _ = applied(tmp_path, side="lan")
    eng.sys.new_ssh["lan"] = 1
    eng.sys.listeners = listening
    assert eng.confirm(change_id, lockout_test=True) == "kept"


def test_unknown_table_state_undoes_the_change(tmp_path):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.new_ssh["wan"] = 1
    eng.sys.fail.append((["nft", "list", "tables"], 1))
    with pytest.raises(EngineError, match="undone"):
        eng.confirm(change_id, lockout_test=True)
    assert entry(eng, change_id)["status"] == "rolled_back"


def test_failed_undo_after_a_failed_lockout_test_needs_repair(tmp_path):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.listeners = []
    eng.sys.fail.append((["nft", "-f"], 1))                # putting the old rules back fails too
    with pytest.raises(EngineError, match="fw-agent repair"):
        eng.confirm(change_id, lockout_test=True)
    assert entry(eng, change_id)["status"] == "needs_repair"


def test_late_confirm_does_nothing_more(tmp_path):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.new_ssh["wan"] = 1
    eng.rollback(change_id, reason="timer")
    loads = len(nft_loads(eng))
    with pytest.raises(EngineError, match="too late"):
        eng.confirm(change_id, lockout_test=True)
    assert len(nft_loads(eng)) == loads and entry(eng, change_id)["status"] == "rolled_back"


def test_confirm_after_the_deadline_undoes_even_if_the_timer_is_late(tmp_path, monkeypatch):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.new_ssh["wan"] = 1
    monkeypatch.setattr(eng, "_recover_expired_locked", lambda: [])       # the timer and recovery have not run
    eng.store.update_history(change_id, confirm_by="2000-01-01T00:00:00+00:00")
    with pytest.raises(EngineError, match="too late"):
        eng.confirm(change_id, lockout_test=True)
    assert entry(eng, change_id)["status"] == "rolled_back" and eng.policy().rules == []


def test_deadline_passing_during_the_checks_still_undoes(tmp_path, monkeypatch):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.new_ssh["wan"] = 1
    real = eng._lockout_problem

    def slow(side):                                         # the deadline passes while the checks run
        eng.store.update_history(change_id, confirm_by="2000-01-01T00:00:00+00:00")
        return real(side)
    monkeypatch.setattr(eng, "_lockout_problem", slow)
    with pytest.raises(EngineError, match="too late"):
        eng.confirm(change_id, lockout_test=True)
    assert entry(eng, change_id)["status"] == "rolled_back"


def test_revoking_chat_permission_stops_an_agents_change_being_kept(tmp_path):
    eng, change_id, cfg_file, raw = applied(tmp_path, origin="chat", chat_can_apply=True)
    eng.sys.new_ssh["wan"] = 1
    cfg_file.write_text(yaml.safe_dump({**raw, "chat_can_apply": False}))
    with pytest.raises(EngineError, match="chat_can_apply"):
        eng.confirm(change_id, lockout_test=True)
    assert entry(eng, change_id)["status"] == "pending_confirm"


def test_typed_confirmation_is_unchanged(tmp_path):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.table = False
    eng.sys.listeners = []
    assert eng.confirm(change_id) == "kept" and entry(eng, change_id)["status"] == "confirmed"
    assert "kept_by" not in entry(eng, change_id)


def test_missing_ss_program_is_reported_before_any_change(tmp_path):
    eng, _, _ = wan_gateway(tmp_path)
    eng.sys.missing = ("ss",)
    refused_apply(eng, "missing program")


def test_confirm_command_runs_the_lockout_test(tmp_path, monkeypatch, capsys):
    eng, change_id, _, _ = applied(tmp_path)
    monkeypatch.setattr(cli, "make_engine", lambda args: eng)
    assert cli.main(["confirm", change_id]) != 0
    said = capsys.readouterr()
    assert "Log in to the gateway again" in said.err + said.out
    eng.sys.new_ssh["wan"] = 1
    assert cli.main(["confirm", change_id]) == 0 and "still works" in capsys.readouterr().out
    assert cli.main(["confirm", change_id]) == 0 and "already kept" in capsys.readouterr().out


# ---------------------------------------------------------------- fixes from the code review (Codex, 29 Nov 2026)

def input_chain(text):
    lines = [l.strip() for l in text.splitlines()]
    start = lines.index("chain input {")
    return lines[start + 2:lines.index("}", start)]


def test_nothing_is_dropped_ahead_of_the_established_shortcut(tmp_path):
    # Follow-up review finding 4: a drop on the SSH port placed before "established" also hit
    # replies to the gateway's own outbound connections that happened to use that local port.
    # The first rule of the input chain stays the established shortcut, whatever the WAN settings.
    for admin in ({}, {"wan_sources": "any"}, {"wan_sources": ["198.51.100.0/24"]}, {"wan_sources": ["fd00::/8"]},
                  {"wan_sources": "any", "tcp_ports": [40022]}):
        chain = input_chain(nft(tmp_path, **admin))
        assert chain[0] == "ct state established,related accept", admin
        established = chain.index("ct state established,related accept")
        assert not [l for l in chain[:established] if "drop" in l]
        assert not [l for l in chain if 'iifname "eth0"' in l and " drop" in l]


def test_wan_page_is_refused_unless_the_page_service_owns_its_port(tmp_path):
    # Code review finding 1 (and its follow-up): whatever listens on web_port would be exposed
    # through the page rule, so it must be the status-page service itself, by process id.
    eng, _, _ = wan_gateway(tmp_path, admin={"wan_status_page": True})
    ssh = ("0.0.0.0", 22, "sshd")
    for other in (("0.0.0.0", 8080, "sshd"), ("0.0.0.0", 8080, "python3", 999), ("0.0.0.0", 8080, None)):
        eng.sys.listeners = [ssh, other]
        refused_apply(eng, "web_port")
    eng.sys.listeners = None
    refused_apply(eng, "web_port")                                   # could not check is not fine
    # Third review finding 1: a socket shared with another process (ss lists every owner).
    eng.sys.listeners = [ssh, ("0.0.0.0", 8080, [("fw-agent", eng.sys.web_pid), ("nc", 999)])]
    refused_apply(eng, "web_port")
    eng.sys.listeners = [ssh, ("192.168.10.1%eth1", 8080, "python3", eng.sys.web_pid)]
    eng.sys.web_pid_known = False
    refused_apply(eng, "web_port")                                   # the service's process id can't be read
    eng.sys.web_pid_known = True
    apply_ok(eng, [YT])                                              # the page service itself: fine
    eng.sys.listeners = [ssh]
    apply_ok(eng, [NTP])                                             # nothing listening there yet: fine
    eng2, _, _ = wan_gateway(tmp_path / "b", admin={})
    eng2.sys.listeners = [ssh, ("0.0.0.0", 8080, "sshd")]
    apply_ok(eng2, [YT])                                             # no WAN page: not this check's business


def test_forwarded_traffic_never_counts_as_a_login(tmp_path):
    # Finding 3: "new-ssh-wan" is a valid rule id, and its forward counter carries the same comment.
    eng, _, _ = wan_gateway(tmp_path)
    counted = {"nftables": [
        {"rule": {"chain": "input", "comment": "fwagent:new-ssh-lan", "expr": [{"counter": {"packets": 0, "bytes": 0}}]}},
        {"rule": {"chain": "input", "comment": "fwagent:new-ssh-wan", "expr": [{"counter": {"packets": 0, "bytes": 0}}]}},
        {"rule": {"chain": "forward", "comment": "fwagent:new-ssh-wan", "expr": [{"counter": {"packets": 7, "bytes": 420}}]}},
        {"rule": {"chain": "forward", "comment": "fwagent:new-ssh-lan", "expr": [{"counter": {"packets": 9, "bytes": 540}}]}}]}
    real = eng.sys.run
    eng.sys.run = lambda cmd, **kw: json.dumps(counted) if cmd[:3] == ["nft", "-j", "list"] else real(cmd, **kw)
    assert eng._new_ssh_logins() == {"lan": 0, "wan": 0}


@pytest.mark.parametrize("side,listening,ok", [
    ("wan", [("0.0.0.0%eth1", 22, "sshd")], False),                 # tied to the LAN port: no use to the WAN side
    ("wan", [("0.0.0.0%eth0", 22, "sshd")], True),
    ("lan", [("0.0.0.0%eth0", 22, "sshd")], False),
    ("lan", [("192.168.10.1%eth1", 22, "sshd")], True)])
def test_listener_tied_to_the_other_port_does_not_count(tmp_path, side, listening, ok):
    eng, change_id, _, _ = applied(tmp_path, side=side)
    eng.sys.new_ssh[side] = 1
    eng.sys.listeners = listening
    if ok:
        assert eng.confirm(change_id, lockout_test=True) == "kept"
    else:
        with pytest.raises(EngineError, match="undone"):
            eng.confirm(change_id, lockout_test=True)


def test_lockout_test_uses_the_admin_ports_in_force(tmp_path):
    # Finding 4: editing a port out of config.yaml must not skip its check.
    from dataclasses import replace
    eng, change_id, _, _ = applied(tmp_path, admin={"wan_sources": "any", "tcp_ports": [22, 2222]})
    eng.sys.new_ssh["wan"] = 1
    eng.sys.listeners = [("0.0.0.0", 22, "sshd")]                    # nothing on 2222
    eng.config = replace(eng.config, admin_tcp_ports=[22])           # config.yaml edited while the change waits
    with pytest.raises(EngineError, match="admin port 2222"):
        eng.confirm(change_id, lockout_test=True)


def test_late_confirm_with_a_failed_undo_says_so(tmp_path, monkeypatch):
    eng, change_id, _, _ = applied(tmp_path)
    eng.sys.new_ssh["wan"] = 1
    monkeypatch.setattr(eng, "_recover_expired_locked", lambda: [])
    eng.store.update_history(change_id, confirm_by="2000-01-01T00:00:00+00:00")
    eng.sys.fail.append((["nft", "-f"], 1))
    with pytest.raises(EngineError, match="fw-agent repair") as e:
        eng.confirm(change_id, lockout_test=True)
    assert "has been undone" not in str(e.value) and entry(eng, change_id)["status"] == "needs_repair"


def test_dry_run_confirm_never_claims_the_change_was_kept(tmp_path, monkeypatch, capsys):
    cfg = cfg_with(tmp_path)
    eng = Engine(cfg, Store(cfg.state_dir), FakeSystem())            # a dry run
    change = eng.apply(eng.propose([YT], "yt")["id"], approved_by="t")
    monkeypatch.setattr(cli, "make_engine", lambda args: eng)
    assert cli.main(["confirm", change["id"]]) == 0
    out = capsys.readouterr().out
    assert "Dry run" in out and "still works" not in out


@pytest.mark.parametrize("sources,side,wan6,listening,ok", [
    (["198.51.100.0/24"], "wan", False, [("0.0.0.0", 22, "sshd"), ("[::]", 2222, "sshd")], False),   # 2222 only on IPv6
    (["198.51.100.0/24"], "wan", False, [("0.0.0.0", 22, "sshd"), ("203.0.113.7", 2222, "sshd")], True),
    (["fd00::/8"], "wan", True, [("[::]", 22, "sshd"), ("0.0.0.0", 2222, "sshd")], False),
    (["fd00::/8"], "wan", True, [("[::]", 22, "sshd"), ("*", 2222, "sshd")], True),
    # Third review finding 2: with "any", only the families the WAN port really has addresses in count.
    ("any", "wan", False, [("0.0.0.0", 22, "sshd"), ("[::]", 2222, "sshd")], False),          # the WAN port is IPv4 only
    ("any", "wan", True, [("0.0.0.0", 22, "sshd"), ("[::]", 2222, "sshd")], True),            # a dual-stack WAN port
    ("any", "lan", True, [("0.0.0.0", 22, "sshd"), ("[::]", 2222, "sshd")], False)])          # the LAN is IPv4 only
def test_listener_must_be_in_an_address_family_that_side_can_use(tmp_path, sources, side, wan6, listening, ok):
    eng, change_id, _, _ = applied(tmp_path, side=side, admin={"wan_sources": sources, "tcp_ports": [22, 2222]})
    if wan6:
        eng.sys.addrs6["eth0"] = ["2001:db8:1::7"]
    eng.sys.new_ssh[side] = 1
    eng.sys.listeners = listening
    if ok:
        assert eng.confirm(change_id, lockout_test=True) == "kept"
    else:
        with pytest.raises(EngineError, match="admin port 2222"):
            eng.confirm(change_id, lockout_test=True)


def test_family_check_falls_back_to_the_listed_sources_when_addresses_cannot_be_read(tmp_path):
    eng, change_id, _, _ = applied(tmp_path, admin={"wan_sources": "any", "tcp_ports": [22]})
    eng.sys.new_ssh["wan"] = 1
    eng.sys.addr_fail = {"eth0"}
    eng.sys.listeners = [("[::]", 22, "sshd")]
    assert eng.confirm(change_id, lockout_test=True) == "kept"


def test_first_install_keeps_ssh_key_only_until_the_firewall_is_on(tmp_path):
    # Third review finding 3: the advice shown before the firewall is on must not include the
    # LAN password exception, which a WAN-side packet addressed to the LAN address would get.
    cfg, _ = make_cfg(tmp_path, admin={"wan_sources": "any"})
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem())
    eng.sys.addrs["eth0"] = "203.0.113.7"
    eng.sys.sshd["passwordauthentication"] = "yes"
    with pytest.raises(EngineError) as e:
        eng.activate_initial()
    text = str(e.value)
    assert "PasswordAuthentication no" in text and "KbdInteractiveAuthentication no" in text
    assert "Match LocalAddress" not in text.split("Once the firewall is on")[0]
    assert "Once the firewall is on" in text and "Match LocalAddress 192.168.10.1" in text


def test_installer_keeps_dnsmasq_from_starting_during_package_install():
    # Third review finding 4: Debian starts dnsmasq as soon as the package is installed, with
    # default settings that answer the WAN-side network.
    text = (Path(__file__).parent.parent / "install.sh").read_text()
    hold, install = text.index("policy-rc.d"), text.index("apt-get install")
    assert hold < install and "exit 101" in text and "rm -f /usr/sbin/policy-rc.d" in text
    assert subprocess.run(["sh", "-n", str(Path(__file__).parent.parent / "install.sh")]).returncode == 0


def test_status_page_password_needs_eight_characters(monkeypatch, capsys):
    # Owner's choice (29 Nov 2026): the page is view-only, so 8 is enough.
    import getpass
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "1234567")
    assert cli.main(["hash-password"]) == 1 and "at least 8 characters" in capsys.readouterr().out
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "12345678")
    assert cli.main(["hash-password"]) == 0
    out = capsys.readouterr().out
    assert out.startswith('web_password_hash: "pbkdf2_sha256$')
    assert web.check_password("12345678", out.split('"')[1])


# ---------------------------------------------------------------- HTTPS only (owner's request, 29 Nov 2026)

import http.client
import ssl
from datetime import datetime, timedelta, timezone

from fwagent.engine import System


def https_engine(tmp_path, **admin):
    """A real System (so openssl really runs), with every path under tmp_path."""
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    cfg, raw = make_cfg(tmp_path, admin={"web_password_hash": hash_password("pw"), **admin})
    raw["paths"].update(tls_cert=str(tmp_path / "tls" / "cert.pem"), tls_key=str(tmp_path / "tls" / "key.pem"))
    from fwagent.config import parse_config
    cfg = parse_config(raw)
    return Engine(cfg, Store(cfg.state_dir), System())


def test_certificate_paths_have_defaults_and_can_be_set(tmp_path):
    c = cfg_with(tmp_path)
    assert (str(c.tls_cert_path), str(c.tls_key_path)) == ("/etc/fwagent/tls/cert.pem", "/etc/fwagent/tls/key.pem")


def test_certificate_is_made_once_private_and_long_lived(tmp_path):
    eng = https_engine(tmp_path)
    assert eng.certificate_fingerprint() is None                       # none yet
    cert, key = eng.ensure_certificate()
    assert cert.exists() and key.exists()
    assert (key.stat().st_mode & 0o777) == 0o600 and (key.parent.stat().st_mode & 0o777) == 0o700
    end = subprocess.run(["openssl", "x509", "-enddate", "-noout", "-in", str(cert)], capture_output=True, text=True).stdout
    expires = datetime.strptime(end.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    assert expires > datetime.now(timezone.utc) + timedelta(days=3650)  # more than ten years
    fp = eng.certificate_fingerprint()
    assert re.fullmatch(r"([0-9A-F]{2}:){31}[0-9A-F]{2}", fp)
    shown = subprocess.run(["openssl", "x509", "-fingerprint", "-sha256", "-noout", "-in", str(cert)], capture_output=True, text=True).stdout
    assert shown.strip().split("=", 1)[1] == fp                         # the same value a browser shows
    before = (cert.read_bytes(), key.read_bytes())
    eng.ensure_certificate()                                            # a restart keeps the same certificate
    assert (cert.read_bytes(), key.read_bytes()) == before


def test_half_a_certificate_is_replaced_not_used(tmp_path):
    eng = https_engine(tmp_path)
    cert, key = eng.ensure_certificate()
    key.unlink()
    cert2, key2 = eng.ensure_certificate()
    assert key2.exists() and web.tls_context(cert2, key2) is not None


def test_page_is_served_over_https_only(tmp_path):
    eng = https_engine(tmp_path)
    cert, key = eng.ensure_certificate()
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
    server = make_server(eng, "127.0.0.1", port, tls=web.tls_context(cert, key))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        anyone = ssl.create_default_context()
        anyone.check_hostname, anyone.verify_mode = False, ssl.CERT_NONE

        def https(path, auth=AUTH):
            c = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=anyone)
            c.request("GET", path, headers={"Authorization": auth} if auth else {})
            served = c.sock.getpeercert(binary_form=True)                # the certificate the server showed
            r = c.getresponse()
            return r.status, r.read().decode(), served

        status, body, served = https("/")
        assert status == 200 and 'class="brand">Agentic Router</span>' in body
        from html import escape
        host = escape(socket.gethostname())
        assert f'class="host mono">{host}</span>' in body
        assert f"· Agentic Router · {host}</title>" in body
        assert https("/", auth=None)[0] == 401
        import hashlib
        assert ":".join(f"{b:02X}" for b in hashlib.sha256(served).digest()) == eng.certificate_fingerprint()
        # Plain HTTP gets no HTTP answer of any kind (no page, no login prompt, no redirect):
        # the connection is simply closed, promptly.
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: %s\r\n\r\n" % (port, AUTH.encode()))
            s.settimeout(5)
            answer = b""
            while chunk := s.recv(4096):                                # ends when the server closes; a timeout fails the test
                answer += chunk
        assert not answer.startswith(b"HTTP/") and b"Agentic Router" not in answer
        # A client that connects and says nothing must not hold up anyone else: it is still
        # connected while the next request is served.
        with socket.create_connection(("127.0.0.1", port), timeout=5) as silent:
            assert https("/")[0] == 200
            assert https("/history")[0] == 200
            silent.settimeout(web.Handler.timeout + 5)
            assert silent.recv(1) == b""                                # ...and is hung up on after the idle timeout
        assert "https://127.0.0.1" in https_wrong_host(port, anyone)
    finally:
        server.shutdown(); server.server_close()


def https_wrong_host(port, context):
    c = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=context)
    c.putrequest("GET", "/", skip_host=True)
    c.putheader("Host", "evil.example")
    c.endheaders()
    r = c.getresponse()
    assert r.status == 421
    return r.read().decode()


def test_a_real_gateway_always_serves_https(tmp_path, monkeypatch):
    eng = https_engine(tmp_path, wan_status_page=True)
    made = []

    class FakeServer:
        def serve_forever(self):
            return None
    def fake_make_server(engine, host, port, device=None, wan=False, tls=None):
        made.append((host, device, wan, tls))
        return FakeServer()
    monkeypatch.setattr(web, "make_server", fake_make_server)
    monkeypatch.setattr(web, "_recovery_loop", lambda engine, every=10: None)
    web.serve(eng)
    assert [(h, d, w) for h, d, w, _ in made] == [("192.168.10.1", "eth1", False), ("0.0.0.0", "eth0", True)]
    assert all(isinstance(tls, ssl.SSLContext) for *_, tls in made)     # the LAN and the WAN listener alike
    assert eng.config.tls_key_path.exists()


def test_a_real_gateway_does_not_start_the_page_without_a_certificate(tmp_path, monkeypatch):
    eng = https_engine(tmp_path)
    made = []
    monkeypatch.setattr(web, "make_server", lambda *a, **k: made.append(a))
    monkeypatch.setattr(web, "_recovery_loop", lambda engine, every=10: None)
    monkeypatch.setattr(eng, "ensure_certificate", lambda: (_ for _ in ()).throw(EngineError("openssl is missing")))
    with pytest.raises(EngineError):
        web.serve(eng)
    assert made == []                                                   # never a plain-HTTP fallback


def test_dry_run_never_opens_the_status_page(tmp_path, monkeypatch, capsys):
    # HTTPS review finding 1: a dry run would have served plain HTTP on the real address.
    cfg = cfg_with(tmp_path, web_password_hash=hash_password("pw"))
    eng = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    monkeypatch.setattr(cli, "make_engine", lambda args: eng)
    monkeypatch.setattr(web, "serve", lambda engine: (_ for _ in ()).throw(AssertionError("served")))
    assert cli.main(["--dry-run", "web"]) != 0
    said = capsys.readouterr()
    assert "dry run" in (said.out + said.err).lower()


def test_certificate_is_a_server_certificate_not_an_authority(tmp_path):
    eng = https_engine(tmp_path)
    cert, _ = eng.ensure_certificate()
    text = subprocess.run(["openssl", "x509", "-noout", "-text", "-in", str(cert)], capture_output=True, text=True).stdout
    assert "CA:FALSE" in text and "CA:TRUE" not in text and "TLS Web Server Authentication" in text
    assert "IP Address:192.168.10.1" in text


def test_a_key_others_can_read_is_never_used(tmp_path):
    # HTTPS review finding 3.
    eng = https_engine(tmp_path)
    cert, key = eng.ensure_certificate()
    key.chmod(0o644)
    with pytest.raises(EngineError, match="readable by others"):
        eng.ensure_certificate()
    key.chmod(0o600)
    eng.ensure_certificate()


def test_an_existing_shared_folder_keeps_its_permissions(tmp_path):
    eng = https_engine(tmp_path)
    shared = eng.config.tls_key_path.parent
    shared.mkdir(parents=True)
    shared.chmod(0o755)                                                 # someone else's folder
    eng.ensure_certificate()
    assert (shared.stat().st_mode & 0o777) == 0o755
    assert (eng.config.tls_key_path.stat().st_mode & 0o777) == 0o600


def test_two_starts_at_once_end_with_one_certificate(tmp_path):
    # HTTPS review finding 4.
    eng = https_engine(tmp_path)
    other = Engine(eng.config, Store(eng.config.state_dir), System())
    results, errors = [], []
    def start(e):
        try:
            results.append(e.ensure_certificate())
        except Exception as err:
            errors.append(err)
    threads = [threading.Thread(target=start, args=(e,)) for e in (eng, other, eng, other)]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert not errors and len(results) == 4
    web.tls_context(*results[0])                                        # a matching pair
    assert sorted(p.name for p in eng.config.tls_key_path.parent.iterdir()) == ["cert.pem", "key.pem"]


def test_bare_address_is_accepted_on_the_default_https_port(tmp_path):
    # HTTPS review finding 5: browsers leave the port out of Host on 443.
    class Conn:
        def getsockname(self):
            return ("192.168.10.1", 443)
    for scheme, port, host, ok in (("https", 443, "192.168.10.1", True), ("https", 443, "192.168.10.1:443", True),
                                   ("https", 8080, "192.168.10.1", False), ("http", 80, "192.168.10.1", True),
                                   ("http", 443, "192.168.10.1", False), ("https", 443, "evil.example", False)):
        assert web.host_allowed([host], "192.168.10.1", port, scheme) is ok, (scheme, port, host)
    assert web.host_allowed([], "192.168.10.1", 443, "https") is False
    assert web.host_allowed(["192.168.10.1", "192.168.10.1"], "192.168.10.1", 443, "https") is False


def test_installer_restarts_the_page_service_whatever_the_firewall_state():
    lines = (Path(__file__).parent.parent / "install.sh").read_text().splitlines()
    restart = [l for l in lines if "try-restart fwagent-web.service" in l]
    assert len(restart) == 1 and restart[0].startswith("systemctl ")     # top level, not inside an if-block


def test_status_and_links_say_https_with_the_fingerprint(tmp_path, capsys):
    eng = https_engine(tmp_path)
    assert eng.status()["page"] == {"scheme": "https", "fingerprint": None}
    eng.ensure_certificate()
    page_info = eng.status()["page"]
    assert page_info["scheme"] == "https" and page_info["fingerprint"] == eng.certificate_fingerprint()
    cli.cmd_status(eng, as_json=False)
    shown = capsys.readouterr().out
    assert "https://192.168.10.1:8080/" in shown and page_info["fingerprint"] in shown
    assert cfg_engine_scheme(tmp_path) == "http"                        # the test double has no certificate


def cfg_engine_scheme(tmp_path):
    cfg = cfg_with(tmp_path / "double")
    return Engine(cfg, Store(cfg.state_dir), FakeSystem()).status()["page"]["scheme"]


def test_lan_diagnostics_requires_existing_page_login(tmp_path):
    get = page(tmp_path)
    try:
        assert get("/lan", auth=None)[0] == 401
        status, _, body = get("/lan")
        assert status == 200 and "Current address" in body
        for path, title in (("/dhcp", "Fixed address"), ("/dns", "Local names"),
                            ("/dns/queries", "Up to 100 queries from the last 15 minutes.")):
            assert get(path, auth=None)[0] == 401
            status, _, body = get(path)
            assert status == 200 and title in body
    finally:
        get.server.shutdown()
        get.server.server_close()


def test_installer_prints_setup_steps_only_on_first_install():
    import subprocess
    installer = (Path(__file__).parent.parent / "install.sh").read_text()
    summary = installer[installer.rindex('if [ "$ACTIVE" = yes ]; then'):]
    for active in ("yes", "no"):
        output = subprocess.check_output(["sh", "-c", summary], text=True, env={"ACTIVE": active})
        assert ("first-time setup" in output) == (active == "no")
        assert "still OFF" not in output
