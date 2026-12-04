"""Saved rule sets: the settings and the file store (Task 1)."""
from __future__ import annotations

import argparse
import json
import stat
from pathlib import Path

import pytest
import yaml

from fwagent import cli, rulesets
from fwagent.config import ConfigError, parse_config
from fwagent.engine import Engine, EngineError, System
from fwagent.policy import Policy, Rule, Store, apply_ops

CID = {"id": "cid-services", "title": "Lab CID services", "domains": ["cid.example.com"], "ports": [443]}
CID_RENAMED = {**CID, "title": "CID services renamed"}
IOT = {"id": "aws-iot", "title": "AWS IoT", "domains": ["iot.us-east-1.amazonaws.com"], "ports": [443]}
WIN = {"id": "windows-update", "title": "Windows Update", "domains": ["microsoft.com"], "ports": [443]}
PS = {"id": "powershell", "title": "PowerShell sources", "domains": ["powershellgallery.com"], "ports": [443]}
TIME = {"id": "time-sync", "title": "Time sync", "domains": ["pool.ntp.org"], "protocol": "udp", "ports": [123]}


def raw(tmp_path, **extra):
    return {
        "network": {"wan_interface": "eth0", "lan_interface": "eth1", "lan_address": "192.168.10.1/24",
                    "dhcp_range": {"start": "192.168.10.100", "end": "192.168.10.200"}},
        "paths": {"state_dir": str(tmp_path / "state"), "nft_file": str(tmp_path / "fw.nft"),
                  "dnsmasq_file": str(tmp_path / "dnsmasq.d" / "fwagent.conf"),
                  "sets_dir": str(tmp_path / "sets")},
        **extra,
    }


@pytest.fixture
def cfg(tmp_path):
    return parse_config(raw(tmp_path))


def make_set(set_id, name, rules, fingerprint="f" * 64):
    return rulesets.RuleSet(id=set_id, name=name, rules=tuple(Rule.from_dict(r) for r in rules),
                            saved_at="2026-12-03T10:00:00+00:00", saved_via="test",
                            config_fingerprint=fingerprint)


def policy_with(rules):
    return apply_ops(Policy(), [{"op": "replace_all", "rules": rules}], source="x")


def test_config_defaults_and_strict_types(tmp_path):
    r = raw(tmp_path)
    del r["paths"]["sets_dir"]
    cfg = parse_config(r)
    assert cfg.status_page_can_switch_sets is False and cfg.sets_dir == Path("/var/lib/fwagent-sets")
    assert parse_config(raw(tmp_path)).sets_dir == tmp_path / "sets"
    with pytest.raises(ConfigError):
        parse_config(raw(tmp_path, status_page_can_switch_sets="false"))   # rule 4n
    assert parse_config(raw(tmp_path, status_page_can_switch_sets=True)).status_page_can_switch_sets is True


def test_a_saved_set_reads_back_the_same(cfg, tmp_path):
    s = make_set("fr-1-4", "FR 1.4 Hub Rules", [CID, WIN, PS, TIME])
    rulesets.write(cfg.sets_dir, s)
    assert rulesets.load(cfg.sets_dir, "fr-1-4", cfg) == s
    assert [x.id for x in rulesets.load_all(cfg.sets_dir, cfg)[0]] == ["no-rules", "fr-1-4"]
    assert stat.S_IMODE(cfg.sets_dir.stat().st_mode) == 0o700
    assert set(json.loads((cfg.sets_dir / "fr-1-4.json").read_text())) == {
        "id", "name", "rules", "saved_at", "saved_via", "config_fingerprint"}


def test_the_empty_set_is_built_in_and_protected(cfg, tmp_path):
    assert rulesets.load(cfg.sets_dir, "no-rules", cfg).rules == ()
    assert rulesets.empty_set().name == "No rules (block everything)"
    with pytest.raises(rulesets.SetError):
        rulesets.write(cfg.sets_dir, make_set("no-rules", "x", []))
    with pytest.raises(rulesets.SetError):
        rulesets.remove(cfg.sets_dir, "no-rules")


def test_a_missing_folder_is_just_the_built_in_set(cfg):
    sets, problems = rulesets.load_all(cfg.sets_dir / "nowhere", cfg)
    assert [s.id for s in sets] == ["no-rules"] and problems == []


def test_an_unreadable_folder_is_one_problem_and_never_raises(cfg, tmp_path):
    not_a_folder = tmp_path / "afile"
    not_a_folder.write_text("x")
    sets, problems = rulesets.load_all(not_a_folder, cfg)
    assert [s.id for s in sets] == ["no-rules"] and len(problems) == 1


def test_remove_and_file_hash(cfg):
    rulesets.write(cfg.sets_dir, make_set("a", "A", [CID]))
    h = rulesets.file_hash(cfg.sets_dir, "a")
    assert h and len(h) == 64 and rulesets.file_hash(cfg.sets_dir, "b") is None
    rulesets.remove(cfg.sets_dir, "a")
    assert rulesets.file_hash(cfg.sets_dir, "a") is None
    with pytest.raises(rulesets.SetError):
        rulesets.remove(cfg.sets_dir, "a")
    with pytest.raises(rulesets.SetError):
        rulesets.load(cfg.sets_dir, "a", cfg)


def valid_file(**changes):
    body = {"id": "a", "name": "A", "rules": [CID], "saved_at": "t", "saved_via": "test",
            "config_fingerprint": "f" * 64}
    body.update(changes)
    return json.dumps(body)


@pytest.mark.parametrize("content,word", [
    ("not json", "a.json"),
    (valid_file(extra=1), "extra"),
    (valid_file(id="other"), "other"),
    (valid_file(name="<b>"), "name"),
    (valid_file(name="x" * 81), "name"),
    (valid_file(rules=[{**CID, "domains": ["bad domain!"]}]), "bad domain"),
    (valid_file(rules=[{**CID, "title": "a:b"}]), "title"),
    (valid_file(rules=[CID, CID]), "duplicate"),
    (valid_file(rules=[{**CID, "bogus": 1}]), "bogus"),
    (valid_file(id="no-rules"), "no-rules"),
])
def test_bad_set_files_are_left_out_and_reported(cfg, content, word):
    cfg.sets_dir.mkdir(parents=True)
    (cfg.sets_dir / "a.json").write_text(valid_file())
    assert [s.id for s in rulesets.load_all(cfg.sets_dir, cfg)[0]] == ["no-rules", "a"]   # the file is fine as is
    (cfg.sets_dir / "a.json").write_text(content)
    sets, problems = rulesets.load_all(cfg.sets_dir, cfg)
    assert [s.id for s in sets] == ["no-rules"] and len(problems) == 1
    assert "a.json" in problems[0] and word in problems[0]
    with pytest.raises(rulesets.SetError):
        rulesets.load(cfg.sets_dir, "a", cfg)


def test_in_force_compares_exactly_and_ignores_order_and_engine_fields():
    fr13, fr14i = make_set("fr-1-3", "FR 1.3", [CID, IOT]), make_set("fr-1-4-i", "Interim", [CID_RENAMED, IOT])
    live = policy_with([IOT, CID])
    assert rulesets.in_force(live, [rulesets.empty_set(), fr13, fr14i]) == fr13
    assert rulesets.in_force(policy_with([CID]), [fr13]) is None
    assert rulesets.in_force(Policy(), [rulesets.empty_set(), fr13]).id == "no-rules"
    assert "created_at" not in rulesets.comparable(live.rules)[0]


def test_in_force_with_two_identical_sets_picks_the_first_by_name():
    a, b = make_set("b-set", "Alpha", [CID]), make_set("a-set", "Beta", [CID])
    assert rulesets.in_force(policy_with([CID]), [b, a]).id == "b-set"


def test_the_fingerprint_follows_config_and_rules(cfg, tmp_path):
    rules = (Rule.from_dict(CID),)
    base = rulesets.config_fingerprint(rules, cfg)
    assert len(base) == 64 and base == rulesets.config_fingerprint(rules, cfg)
    quic = parse_config(raw(tmp_path, allow_quic=True))
    assert rulesets.config_fingerprint(rules, quic) != base


def test_reset_refuses_a_sets_folder_inside_the_records_folder(cfg, tmp_path):
    state = Path(cfg.state_dir)
    state.mkdir(parents=True)
    cfg.sets_dir = state / "sets"
    cfg.sets_dir.mkdir()
    eng = Engine(cfg, Store(cfg.state_dir), System(dry_run=True))
    eng.dns_log = tmp_path / "dns.log"
    with pytest.raises(EngineError, match="records folder"):
        eng.reset()
    assert cfg.sets_dir.exists()


def dry_args(cfg_file):
    return argparse.Namespace(config=str(cfg_file), dry_run=True, state_dir=None)


def test_a_dry_run_never_writes_the_real_sets_folder(cfg, tmp_path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw(tmp_path)))
    real = tmp_path / "sets"
    rulesets.write(real, make_set("a", "A", [CID]))
    before = (real / "a.json").read_text()
    eng = cli.make_engine(dry_args(cfg_file))
    sandbox_sets = Path(eng.config.sets_dir)
    assert sandbox_sets != real and real not in sandbox_sets.parents
    assert Path(eng.config.state_dir) not in sandbox_sets.parents       # not inside the sandbox state folder
    assert (sandbox_sets / "a.json").exists()                           # a copy of what was there
    rulesets.remove(sandbox_sets, "a")
    rulesets.write(sandbox_sets, make_set("b", "B", [IOT]))
    assert (real / "a.json").read_text() == before and not (real / "b.json").exists()


def test_a_dry_run_with_no_sets_folder_still_gets_its_own(cfg, tmp_path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw(tmp_path)))
    eng = cli.make_engine(dry_args(cfg_file))
    assert Path(eng.config.sets_dir) != tmp_path / "sets"


# ================================================================ Task 2: saving and deleting
from test_review_fixes import _mcp_tools, apply_ok, live_engine  # noqa: E402

from fwagent.policy import PolicyError  # noqa: E402


@pytest.fixture
def eng(tmp_path):
    e = live_engine(tmp_path)
    e.config.sets_dir = tmp_path / "sets"
    e._reload_config = lambda: None   # no config file behind it; keep the sets folder above
    return e


def add(rule):
    return {"op": "add_rule", "rule": rule}


def test_saving_a_set_needs_approval_and_writes_nothing_before(eng):
    p = eng.propose_set_save("fr-1-4", "FR 1.4 Hub Rules", [CID, WIN, PS, TIME])
    assert p["kind"] == "save_set" and not (eng.config.sets_dir / "fr-1-4.json").exists()
    assert p["diff"][0] == 'Save rule set "FR 1.4 Hub Rules"'
    assert any("cid.example.com" in line for line in p["diff"])            # rule 4m: rules in full
    assert any("pool.ntp.org" in line and "123" in line for line in p["diff"])
    for key in ("id", "created_at", "summary", "command", "via", "state", "warnings", "diff"):
        assert key in p                                                     # what existing readers use
    entry = eng.approve_set_change(p["id"], "owner")
    assert entry["status"] == "saved" and entry["id"] == p["id"] and entry["set_id"] == "fr-1-4"
    assert "before" not in entry and "after" not in entry
    saved = rulesets.load(eng.config.sets_dir, "fr-1-4", eng.config)
    assert saved.name == "FR 1.4 Hub Rules" and [r.id for r in saved.rules] == [
        "cid-services", "windows-update", "powershell", "time-sync"]
    assert saved.config_fingerprint == rulesets.config_fingerprint(saved.rules, eng.config)
    assert eng.policy().rules == []                                          # nothing went live
    assert not [c for c in eng.sys.log if c[:2] == ["nft", "-f"] or c[:2] == ["systemctl", "restart"]]
    assert ["nft", "-c", "-f"] in [c[:3] for c in eng.sys.log]                # checked as on apply
    assert eng.store.history()[-1]["status"] == "saved"
    assert eng.store.load_proposal(p["id"])["state"] == "applied"
    with pytest.raises(EngineError):
        eng.approve_set_change(p["id"], "owner")                            # only once


def test_history_is_recorded_before_the_file_is_touched(eng, monkeypatch):
    p = eng.propose_set_save("a", "A", [CID])
    seen = []
    real = rulesets.write
    monkeypatch.setattr(rulesets, "write", lambda folder, s: (seen.append(eng.store.history()[-1]["status"]), real(folder, s)))
    eng.approve_set_change(p["id"], "owner")
    assert seen == ["saving"]
    p = eng.propose_set_delete("a")
    monkeypatch.setattr(rulesets, "remove", lambda folder, i: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(EngineError):
        eng.approve_set_change(p["id"], "owner")
    assert eng.store.history()[-1]["status"] == "failed" and (eng.config.sets_dir / "a.json").exists()


def test_save_live_copies_the_rules_when_proposed_and_goes_stale(eng):
    apply_ok(eng, [add(CID)])
    p = eng.propose_set_save_live("now", "Now")
    assert p["kind"] == "save_set" and p["base_hash"] and [r["id"] for r in p["set"]["rules"]] == ["cid-services"]
    apply_ok(eng, [add(IOT)])
    assert p["id"] not in [x["id"] for x in eng.open_proposals()]
    with pytest.raises(EngineError, match="changed"):
        eng.approve_set_change(p["id"], "owner")
    assert not (eng.config.sets_dir / "now.json").exists()
    p = eng.propose_set_save_live("now", "Now")
    eng.approve_set_change(p["id"], "owner")
    assert {r.id for r in rulesets.load(eng.config.sets_dir, "now", eng.config).rules} == {"cid-services", "aws-iot"}


def test_a_save_over_a_set_changed_meanwhile_is_refused(eng):
    eng.approve_set_change(eng.propose_set_save("a", "A", [CID])["id"], "owner")
    p = eng.propose_set_save("a", "A two", [IOT])
    assert p["diff"][0] == 'Replace rule set "A two"' and "Old rules:" in p["diff"]
    assert any("cid.example.com" in line for line in p["diff"]) and any("amazonaws" in line for line in p["diff"])
    other = eng.propose_set_save("a", "A three", [WIN])
    eng.approve_set_change(other["id"], "owner")
    assert p["id"] not in [x["id"] for x in eng.open_proposals()]
    with pytest.raises(EngineError, match="changed since"):
        eng.approve_set_change(p["id"], "owner")
    assert rulesets.load(eng.config.sets_dir, "a", eng.config).name == "A three"
    new = eng.propose_set_save("b", "B", [CID])
    rulesets.write(eng.config.sets_dir, make_set("b", "B by hand", [IOT]))   # a set appears meanwhile
    with pytest.raises(EngineError, match="changed since"):
        eng.approve_set_change(new["id"], "owner")


def test_deleting_a_set(eng):
    eng.approve_set_change(eng.propose_set_save("a", "A", [CID])["id"], "owner")
    p = eng.propose_set_delete("a")
    assert p["kind"] == "delete_set" and p["diff"][0] == 'Delete rule set "A"'
    assert any("cid.example.com" in line for line in p["diff"])
    assert (eng.config.sets_dir / "a.json").exists()
    entry = eng.approve_set_change(p["id"], "owner")
    assert entry["status"] == "deleted" and entry["set_name"] == "A"
    assert not (eng.config.sets_dir / "a.json").exists()
    with pytest.raises(rulesets.SetError):
        eng.propose_set_delete("a")
    with pytest.raises(rulesets.SetError):
        eng.propose_set_delete("no-rules")
    with pytest.raises(rulesets.SetError):
        eng.propose_set_save("no-rules", "Mine", [CID])


def test_saving_works_while_off_or_a_change_waits_but_not_mid_reset(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    eng.config.sets_dir = tmp_path / "sets"
    eng._reload_config = lambda: None
    eng.approve_set_change(eng.propose_set_save("a", "A", [CID])["id"], "owner")   # gateway off
    (eng.store.dir / "init-confirmed").write_text("x")
    eng.apply(eng.propose([add(IOT)], "iot")["id"], approved_by="t")              # left waiting
    assert eng.pending_change()
    eng.approve_set_change(eng.propose_set_save("b", "B", [IOT])["id"], "owner")
    p = eng.propose_set_save("c", "C", [WIN])
    (eng.store.dir / "reset-pending").write_text("{}")
    with pytest.raises(EngineError, match="reset"):
        eng.approve_set_change(p["id"], "owner")
    with pytest.raises(EngineError, match="reset"):
        eng.propose_set_save("d", "D", [WIN])
    assert not (eng.config.sets_dir / "c.json").exists()


def test_bad_rules_are_refused_when_saving(eng):
    with pytest.raises(PolicyError, match="bogus"):
        eng.propose_set_save("a", "A", [{**CID, "bogus": 1}])
    with pytest.raises(PolicyError):
        eng.propose_set_save("a", "A", [{**CID, "domains": ["bad domain!"]}])
    with pytest.raises(PolicyError):
        eng.propose_set_save("a", "A", [CID, CID])
    with pytest.raises(PolicyError):
        eng.propose_set_save("Bad Id", "A", [CID])
    with pytest.raises(PolicyError):
        eng.propose_set_save("a", "<b>", [CID])
    with pytest.raises(PolicyError):
        eng.propose_set_save("a", "A", "not a list")
    assert eng.store.list_proposals() == []


def test_config_additions_are_warned_and_checked_at_approval(eng):
    eng.config.allow_quic = True
    p = eng.propose_set_save("a", "A", [CID])
    assert any("QUIC" in w or "quic" in w for w in p["warnings"])
    eng.config.allow_quic = False                       # config edited before approval
    assert p["id"] not in [x["id"] for x in eng.open_proposals()]
    with pytest.raises(EngineError, match="config.yaml"):
        eng.approve_set_change(p["id"], "owner")


def test_saving_a_copy_of_another_set_warns(eng):
    eng.approve_set_change(eng.propose_set_save("a", "A", [CID])["id"], "owner")
    p = eng.propose_set_save("b", "B", [CID])
    assert any('"A"' in w for w in p["warnings"])


def test_chat_approval_needs_chat_can_apply(eng):
    p = eng.propose_set_save("a", "A", [CID], via="chat")
    eng._require_chat_permission = lambda: (_ for _ in ()).throw(EngineError("chat is not allowed"))
    with pytest.raises(EngineError, match="chat is not allowed"):
        eng.approve_set_change(p["id"], "chat user", origin="chat")
    assert not (eng.config.sets_dir / "a.json").exists()


def test_chat_approval_reads_the_setting_at_use(tmp_path):
    cfg_file = tmp_path / "config.yaml"
    body = {**raw(tmp_path), "chat_can_apply": False}
    cfg_file.write_text(yaml.safe_dump(body))
    from test_review_fixes import LiveFakeSystem
    cfg = parse_config(body)
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem(), config_path=cfg_file)
    p = eng.propose_set_save("a", "A", [CID], via="chat")
    with pytest.raises(EngineError, match="chat_can_apply"):
        eng.approve_set_change(p["id"], "chat user", origin="chat")
    cfg_file.write_text(yaml.safe_dump({**body, "chat_can_apply": True}))
    assert eng.approve_set_change(p["id"], "chat user", origin="chat")["status"] == "saved"


def test_save_and_delete_cannot_be_undone(eng):
    entry = eng.approve_set_change(eng.propose_set_save("a", "A", [CID])["id"], "owner")
    with pytest.raises(EngineError, match="can't be undone"):
        eng.propose_undo(entry["id"])
    entry = eng.approve_set_change(eng.propose_set_delete("a")["id"], "owner")
    with pytest.raises(EngineError, match="can't be undone"):
        eng.propose_undo(entry["id"])


def test_set_proposals_never_go_through_apply(eng):
    p = eng.propose_set_save("a", "A", [CID])
    with pytest.raises(EngineError):
        eng.apply(p["id"], approved_by="t")
    assert eng.store.history() == [] and not (eng.config.sets_dir / "a.json").exists()
    q = eng.propose([add(CID)], "cid")
    with pytest.raises(EngineError, match="apply"):
        eng.approve_set_change(q["id"], "owner")


def test_old_or_discarded_set_proposals_are_refused(eng):
    p = eng.propose_set_save("a", "A", [CID])
    eng.discard(p["id"])
    with pytest.raises(EngineError):
        eng.approve_set_change(p["id"], "owner")
    p = eng.propose_set_save("a", "A", [CID])
    p["created_at"] = "2020-01-01T00:00:00+00:00"
    eng.store.save_proposal(p)
    assert eng.open_proposals() == []
    with pytest.raises(EngineError, match="24 hours"):
        eng.approve_set_change(p["id"], "owner")


def test_status_lists_sets_and_which_is_in_force(eng):
    st = eng.status()["rule_sets"]
    assert st["in_force"] == "no-rules" and [s["id"] for s in st["sets"]] == ["no-rules"]
    eng.approve_set_change(eng.propose_set_save("a", "A", [CID])["id"], "owner")
    apply_ok(eng, [add(CID)])
    (eng.config.sets_dir / "broken.json").write_text("not json")
    st = eng.status()["rule_sets"]
    assert st["in_force"] == "a" and [s["id"] for s in st["sets"]] == ["no-rules", "a"]
    assert any("cid.example.com" in d for d in st["sets"][1]["rules"])
    assert len(st["problems"]) == 1 and "broken.json" in st["problems"][0]
    apply_ok(eng, [add(IOT)])
    assert eng.status()["rule_sets"]["in_force"] is None


def test_open_proposals_lists_waiting_set_proposals(eng):
    change = eng.propose([add(IOT)], "iot")
    p = eng.propose_set_save("a", "A", [CID])
    assert {x["id"] for x in eng.open_proposals()} == {p["id"], change["id"]}
    apply_ok(eng, [add(WIN)])          # live rules moved on: the change goes stale, the set save does not
    assert [x["id"] for x in eng.open_proposals()] == [p["id"]]


def test_readers_cope_with_a_waiting_set_proposal(eng, monkeypatch, capsys):
    import asyncio
    from fwagent.web import render_activity_changes, render_overview, render_proposal
    p = eng.propose_set_save("a", "A", [CID])
    monkeypatch.setattr(cli, "make_engine", lambda args: eng)
    assert cli.main(["--config", "unused.yaml", "proposals"]) == 0
    assert 'Save rule set "A"' in capsys.readouterr().out
    st = eng.status()
    assert "Waiting for approval" in render_overview(st)
    assert 'Save rule set' in render_proposal(eng.store.load_proposal(p["id"]), True)
    eng.approve_set_change(p["id"], "owner")
    assert "saved" in render_activity_changes(eng.store.history())
    assert cli.main(["--config", "unused.yaml", "history"]) == 0
    pytest.importorskip("mcp")
    s = _mcp_tools(eng)
    out = str(asyncio.run(s.call_tool("check_proposal", {"proposal_id": p["id"]})))
    assert "applied" in out and "saved" in out
    asyncio.run(s.call_tool("get_status", {}))   # does not fail


# ================================================================ Task 3: switching to a set
CLIENT = "10.0.0.5"


@pytest.fixture
def sw(eng):
    """A protecting gateway whose status page may switch sets."""
    eng.config.status_page_can_switch_sets = True
    eng.config.dhcp_range = ("192.168.10.100", "192.168.10.200")
    loaded(eng)
    return eng


def loaded(eng):
    """Rules files in place and loaded, as on a switched-on gateway."""
    from fwagent.compiler import compile_dnsmasq, compile_nft
    Path(eng.config.nft_path).write_text(compile_nft(Policy(), eng.config))
    Path(eng.config.dnsmasq_path).parent.mkdir(parents=True, exist_ok=True)
    Path(eng.config.dnsmasq_path).write_text(compile_dnsmasq(Policy(), eng.config))
    eng.sys.table = True


def saved(eng, set_id, name, rules):
    eng.approve_set_change(eng.propose_set_save(set_id, name, rules)["id"], "owner")
    return rulesets.file_hash(eng.config.sets_dir, set_id)


def switch(eng, set_id, set_hash=None, shown=None):
    if set_hash is None:
        set_hash = "builtin" if set_id == "no-rules" else rulesets.file_hash(eng.config.sets_dir, set_id)
    return eng.switch_to_set(set_id, shown if shown is not None else eng.policy_hash(), set_hash, CLIENT)


def with_lan_records(eng, rules):
    pol = apply_ops(Policy(), [
        {"op": "replace_all", "rules": rules},
        {"op": "set_reservation", "mac": "02:00:00:00:00:01", "hostname": "test-client", "ip": "192.168.10.3"},
        {"op": "set_dns", "hostname": "printer", "ip": "192.168.10.4"},
        {"op": "set_port_forward", "protocol": "tcp", "wan_port": 8443, "ip": "192.168.10.3", "destination_port": 443},
    ], source="x")
    eng.store.save_policy(pol)
    return pol


def rule_ids(eng):
    return sorted(r.id for r in eng.policy().rules)


def test_switch_replaces_only_the_allow_rules_and_is_kept(sw):
    old = with_lan_records(sw, [CID, IOT])
    saved(sw, "fr-1-4", "FR 1.4 Hub Rules", [CID, WIN, PS, TIME])
    entry = switch(sw, "fr-1-4")
    assert rule_ids(sw) == sorted(["cid-services", "windows-update", "powershell", "time-sync"])
    now = sw.policy()
    assert now.reservations == old.reservations and now.dns_records == old.dns_records
    assert now.port_forwards == old.port_forwards
    last = sw.store.history()[-1]
    for e in (entry, last):
        assert e["status"] == "confirmed" and e["via"] == "status page"
        assert e["approved_by"] == "status page from 10.0.0.5" and e["summary"] == "Switched to FR 1.4 Hub Rules"
        assert e["applied_origin"] == "page" and e.get("confirm_by") is None
    assert sw.pending_change() is None
    assert sw.confirm(entry["id"], lockout_test=True) == "already kept"   # fw-agent confirm never sees it
    assert sw.recover_expired() == []                                     # nor does the watchdog
    assert rule_ids(sw) == sorted(["cid-services", "windows-update", "powershell", "time-sync"])
    assert ["systemctl", "is-active", "dnsmasq"] in sw.sys.log                # the keep checks ran
    assert sw.status()["rule_sets"]["in_force"] == "fr-1-4"
    prop = sw.store.load_proposal(entry["id"])
    assert prop["kind"] == "switch" and prop["state"] == "applied" and prop["set_id"] == "fr-1-4"


def test_switch_needs_the_setting_at_use(tmp_path):
    from test_review_fixes import LiveFakeSystem
    cfg_file = tmp_path / "config.yaml"
    body = {**raw(tmp_path), "status_page_can_switch_sets": True}
    cfg_file.write_text(yaml.safe_dump(body))
    cfg = parse_config(body)
    eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem(), config_path=cfg_file)
    (eng.store.dir / "init-confirmed").write_text("x")
    loaded(eng)
    saved(eng, "a", "A", [CID])
    shown, set_hash = eng.policy_hash(), rulesets.file_hash(cfg.sets_dir, "a")
    cfg_file.write_text(yaml.safe_dump({**body, "status_page_can_switch_sets": False}))   # page was open
    with pytest.raises(EngineError, match="status_page_can_switch_sets"):
        eng.switch_to_set("a", shown, set_hash, CLIENT)
    assert "status_page_can_switch_sets" in eng.switch_blocked()
    assert eng.policy().rules == [] and [e["kind"] for e in eng.store.history()] == ["save_set"]
    # also refused when the setting goes off between the proposal and apply
    cfg_file.write_text(yaml.safe_dump(body))
    real = eng.apply

    def flip_then_apply(*a, **k):
        cfg_file.write_text(yaml.safe_dump({**body, "status_page_can_switch_sets": False}))
        return real(*a, **k)
    eng.apply = flip_then_apply
    with pytest.raises(EngineError, match="status_page_can_switch_sets"):
        eng.switch_to_set("a", shown, set_hash, CLIENT)
    assert eng.policy().rules == [] and len(eng.store.history()) == 1
    assert all(p["state"] == "discarded" for p in eng.store.list_proposals() if p.get("kind") == "switch")


def test_switch_refuses_when_the_rules_changed_since_the_page_was_shown(sw):
    saved(sw, "a", "A", [CID])
    shown = sw.policy_hash()
    apply_ok(sw, [add(IOT)])                     # someone else changed the rules meanwhile
    with pytest.raises(EngineError, match="The rules changed since you opened this page"):
        switch(sw, "a", shown=shown)
    assert rule_ids(sw) == ["aws-iot"] and sw.store.history()[-1]["summary"] != "Switched to A"
    assert sw.open_proposals() == []
    assert all(p["state"] != "waiting" for p in sw.store.list_proposals() if p.get("kind") == "switch")


def test_switch_refuses_when_the_set_file_changed_since_the_page_was_shown(sw):
    old_hash = saved(sw, "a", "A", [CID])
    saved(sw, "a", "A", [IOT])
    with pytest.raises(EngineError, match="This set was changed since you opened this page"):
        switch(sw, "a", set_hash=old_hash)
    assert sw.policy().rules == []
    with pytest.raises(EngineError, match="This set was changed"):
        switch(sw, "no-rules", set_hash="something else")


def test_switch_refuses_when_config_additions_changed(sw):
    saved(sw, "a", "A", [CID])
    sw.config.allow_quic = True                  # config edited after the set was saved
    with pytest.raises(EngineError, match="Gateway settings have changed since this set was saved; save it again."):
        switch(sw, "a")
    assert sw.policy().rules == [] and sw.store.history()[-1]["kind"] == "save_set"


def test_apply_rechecks_the_set_file_and_fingerprint_under_the_lock(sw):
    """The checks in switch_to_set run before the proposal; apply repeats them under its lock."""
    saved(sw, "a", "A", [CID])
    real = sw.apply

    def edit_then_apply(*a, **k):
        sw.config.allow_quic = True
        return real(*a, **k)
    sw.apply = edit_then_apply
    with pytest.raises(EngineError, match="Gateway settings have changed"):
        switch(sw, "a")
    sw.config.allow_quic = False

    def resave_then_apply(*a, **k):
        rulesets.write(sw.config.sets_dir, make_set("a", "A", [IOT],
                                                    rulesets.config_fingerprint((Rule.from_dict(IOT),), sw.config)))
        return real(*a, **k)
    sw.apply = resave_then_apply
    with pytest.raises(EngineError, match="This set was changed since you opened this page"):
        switch(sw, "a")
    assert sw.policy().rules == [] and sw.store.history()[-1]["kind"] == "save_set"

    saved(sw, "a", "A", [CID])

    def change_rules_then_apply(*a, **k):    # another change lands between propose and apply
        sw.store.save_policy(apply_ops(sw.policy(), [add(WIN)], source="x"))
        return real(*a, **k)
    sw.apply = change_rules_then_apply
    with pytest.raises(EngineError, match="The rules changed since you opened this page"):
        switch(sw, "a")
    assert rule_ids(sw) == ["windows-update"] and sw.store.history()[-1]["kind"] == "save_set"
    assert all(p["state"] == "discarded" for p in sw.store.list_proposals() if p.get("kind") == "switch")


def test_failed_keep_check_puts_the_old_rules_back(sw):
    apply_ok(sw, [add(CID)])
    nft_before = Path(sw.config.nft_path).read_text()
    saved(sw, "b", "B", [IOT, WIN])
    sw.sys.dnsmasq_state = "failed"              # the DNS service did not come back
    with pytest.raises(EngineError, match="previous rules were put back"):
        switch(sw, "b")
    assert rule_ids(sw) == ["cid-services"] and Path(sw.config.nft_path).read_text() == nft_before
    last = sw.store.history()[-1]
    assert last["status"] == "failed" and last["summary"] == "Switched to B" and "dnsmasq" in last["error"]
    assert sw.sys.log[-1] != ["sysctl", "-w", "net.ipv4.ip_forward=0"]
    sw.sys.dnsmasq_state = "active"
    sw.sys.ip_forward = "0"                      # routing is not on after the load
    with pytest.raises(EngineError, match="routing|previous rules"):
        switch(sw, "b")
    assert rule_ids(sw) == ["cid-services"]


def test_routing_off_after_the_switch_puts_the_old_rules_back(sw):
    apply_ok(sw, [add(CID)])
    saved(sw, "b", "B", [IOT])
    real_run = sw.sys.run

    def run(cmd, *a, **k):
        if cmd[:2] == ["nft", "-f"] and sw.store.history()[-1].get("status") == "applying":
            sw.sys.ip_forward = "0"          # the load somehow left routing off
        return real_run(cmd, *a, **k)
    sw.sys.run = run
    with pytest.raises(EngineError, match="routing was not on"):
        switch(sw, "b")
    assert rule_ids(sw) == ["cid-services"] and sw.store.history()[-1]["status"] == "failed"


def test_failed_keep_check_and_failed_restore_needs_repair(sw):
    apply_ok(sw, [add(CID)])
    saved(sw, "b", "B", [IOT])
    sw.sys.dnsmasq_state = "failed"
    real_restore = sw._restore_locked
    sw._restore_locked = lambda change_id, live: (real_restore(change_id, live), "simulated restore failure")[1]
    with pytest.raises(EngineError, match="repair"):
        switch(sw, "b")
    assert sw.store.history()[-1]["status"] == "needs_repair"
    assert "repair" in sw.switch_blocked()


def test_switch_refused_when_rules_not_loaded_or_routing_off(sw):
    saved(sw, "a", "A", [CID])
    sw.sys.table = False
    assert sw.switch_blocked()
    with pytest.raises(EngineError):
        switch(sw, "a")
    sw.sys.table = True
    sw.sys.ip_forward = "0"
    with pytest.raises(EngineError, match="[Rr]outing"):
        switch(sw, "a")
    assert sw.policy().rules == [] and not [c for c in sw.sys.log if c[:2] == ["nft", "-f"]]


def test_switch_is_blocked_while_a_change_waits_or_needs_repair(sw):
    saved(sw, "a", "A", [CID])
    assert sw.switch_blocked() is None
    e = sw.apply(sw.propose([add(IOT)], "iot")["id"], approved_by="t")   # left waiting
    assert "waiting" in sw.switch_blocked()
    with pytest.raises(EngineError, match="waiting"):
        switch(sw, "a")
    sw.confirm(e["id"])
    sw.store.update_history(e["id"], status="needs_repair")
    assert "repair" in sw.switch_blocked()
    with pytest.raises(EngineError, match="repair"):
        switch(sw, "a")
    sw.store.update_history(e["id"], status="confirmed")
    for marker, word in (("init-pending", "switch-on"), ("reset-pending", "reset"), ("off-pending", "off")):
        (sw.store.dir / marker).write_text("{}")
        assert word in sw.switch_blocked().lower()
        with pytest.raises(EngineError):
            switch(sw, "a")
        (sw.store.dir / marker).unlink()
    (sw.store.dir / "init-confirmed").unlink()
    assert "off" in sw.switch_blocked().lower()
    sw.config.status_page_can_switch_sets = False
    assert "status_page_can_switch_sets" in sw.switch_blocked()
    assert rule_ids(sw) == ["aws-iot"]


def test_switching_to_no_rules_empties_the_list(sw):
    with_lan_records(sw, [CID, IOT])
    entry = switch(sw, "no-rules")
    assert sw.policy().rules == [] and entry["summary"] == "Switched to No rules (block everything)"
    assert sw.policy().port_forwards and sw.policy().reservations
    assert ["conntrack", "-F"] in sw.sys.log      # narrowing cuts connections (rule 15)
    assert sw.status()["rule_sets"]["in_force"] == "no-rules"


def test_a_page_apply_can_only_replace_rules(sw):
    p = sw.propose([add(CID)], "cid")
    with pytest.raises(EngineError):
        sw.apply(p["id"], approved_by="page", origin="page")      # a change never through the page
    p = sw.propose([{"op": "replace_all", "rules": [CID]}], "cid")
    with pytest.raises(EngineError):
        sw.apply(p["id"], approved_by="page", origin="page")      # nor a replace_all that is not a switch
    sp = sw.propose([{"op": "replace_all", "rules": []}, add(CID)], "mixed", via="status page",
                    _extra={"kind": "switch", "set_id": "no-rules", "set_file_hash": "builtin",
                            "config_fingerprint": ""})
    with pytest.raises(EngineError, match="replace"):
        sw.apply(sp["id"], approved_by="page", origin="page")
    assert sw.policy().rules == [] and sw.store.history() == []


def test_switch_proposals_are_only_applied_by_the_page(sw):
    saved(sw, "a", "A", [CID])
    p = sw.propose([{"op": "replace_all", "rules": [CID]}], "Switched to A", via="status page",
                   _extra={"kind": "switch", "set_id": "a",
                           "set_file_hash": rulesets.file_hash(sw.config.sets_dir, "a"),
                           "config_fingerprint": rulesets.load(sw.config.sets_dir, "a", sw.config).config_fingerprint})
    assert p["id"] not in [x["id"] for x in sw.open_proposals()]
    sw.config.chat_can_apply = True
    for origin in ("human", "chat"):
        with pytest.raises(EngineError, match="status page"):
            sw.apply(p["id"], approved_by="t", origin=origin)
    with pytest.raises(EngineError):
        sw.approve_set_change(p["id"], "owner")
    assert sw.policy().rules == []


def test_the_page_can_never_save_or_delete_sets(sw):
    p = sw.propose_set_save("a", "A", [CID])
    for origin in ("page", "status page", "anything"):
        with pytest.raises(EngineError):
            sw.approve_set_change(p["id"], "page", origin=origin)
    assert not (sw.config.sets_dir / "a.json").exists()


def test_a_switch_can_be_undone(sw):
    apply_ok(sw, [add(CID), add(IOT)])
    saved(sw, "b", "B", [WIN])
    entry = switch(sw, "b")
    assert rule_ids(sw) == ["windows-update"]
    undo = sw.propose_undo(entry["id"])
    apply_ok_id = sw.apply(undo["id"], approved_by="t")["id"]
    sw.confirm(apply_ok_id)
    assert rule_ids(sw) == ["aws-iot", "cid-services"]


# ================================================================ Task 4: command line and chat
def call(server, name, args):
    import asyncio
    return str(asyncio.run(server.call_tool(name, args)))


def type_answers(monkeypatch, *answers):
    it = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(it))


def test_cli_approve_saves_a_set_after_typed_yes(eng, monkeypatch, capsys):
    p = eng.propose_set_save("a", "A", [CID])
    type_answers(monkeypatch, "yes")
    assert cli.approve_proposal(eng, eng.store.load_proposal(p["id"]), yes=False) == 0
    assert (eng.config.sets_dir / "a.json").exists()
    out = capsys.readouterr().out
    assert 'Saved the rule set "A"' in out and "confirm" not in out.lower()
    assert eng.store.history()[-1]["approved_by"] and eng.store.history()[-1]["status"] == "saved"
    d = eng.propose_set_delete("a")
    type_answers(monkeypatch, "y")
    assert cli.approve_proposal(eng, eng.store.load_proposal(d["id"]), yes=False) == 0
    assert not (eng.config.sets_dir / "a.json").exists()
    assert 'Deleted the rule set "A"' in capsys.readouterr().out


def test_cli_approve_refuses_without_yes(eng, monkeypatch, capsys):
    p = eng.propose_set_save("a", "A", [CID])
    type_answers(monkeypatch, "")
    assert cli.approve_proposal(eng, eng.store.load_proposal(p["id"]), yes=False) == 1
    assert not (eng.config.sets_dir / "a.json").exists() and "Not applied" in capsys.readouterr().out
    assert eng.store.history() == []


def test_cli_approve_of_a_switch_proposal_is_refused_plainly(eng, capsys):
    p = eng.propose_set_save("a", "A", [CID])
    prop = eng.store.load_proposal(p["id"])
    prop["kind"] = "switch"
    assert cli.approve_proposal(eng, prop, yes=True) == 1
    assert "status page" in capsys.readouterr().out and eng.store.history() == []


def test_set_proposals_are_refused_by_apply_with_a_clear_message_even_while_off(tmp_path):
    e = live_engine(tmp_path, activated=False)
    e.config.sets_dir = tmp_path / "sets"
    e._reload_config = lambda: None
    p = e.propose_set_save("a", "A", [CID])
    with pytest.raises(EngineError, match="saves or deletes a rule set") as ei:
        e.apply(p["id"], approved_by="t")
    assert "fw-agent approve" not in str(ei.value) and "not switched on" not in str(ei.value)
    assert e.approve_set_change(p["id"], "owner")["status"] == "saved"   # saving works while off


def test_cli_status_shows_the_set_in_force(eng, capsys):
    cli.cmd_status(eng, False)
    assert "Rule sets: No rules (block everything)" in capsys.readouterr().out   # nothing allowed matches it
    apply_ok(eng, [add(IOT)])
    cli.cmd_status(eng, False)
    assert "Rule sets: Unsaved changes" in capsys.readouterr().out
    eng.approve_set_change(eng.propose_set_save("a", "Hub A", [IOT])["id"], "owner")
    eng.approve_set_change(eng.propose_set_save("b", "Hub B", [CID])["id"], "owner")
    cli.cmd_status(eng, False)
    out = capsys.readouterr().out
    assert "Rule sets: Hub A" in out and "Hub B" in out
    (eng.config.sets_dir / "bad.json").write_text("{not json")
    cli.cmd_status(eng, False)
    assert "bad.json" in capsys.readouterr().out


@pytest.fixture
def chat_eng(tmp_path):
    from test_review_fixes import LiveFakeSystem, make_cfg
    c, _ = make_cfg(tmp_path, chat_can_apply=True)
    e = Engine(c, Store(c.state_dir), LiveFakeSystem())
    e._start_watchdog = lambda change_id, nonce="": None
    (e.store.dir / "init-confirmed").write_text("x")
    e.config.sets_dir = tmp_path / "sets"
    e._reload_config = lambda: None
    return e


def test_chat_save_and_apply_writes_the_set_without_a_confirm_step(chat_eng):
    pytest.importorskip("mcp")
    s = _mcp_tools(chat_eng)
    names = [t.name for t in __import__("asyncio").run(s.list_tools())]
    for n in ("list_rule_sets", "propose_save_rule_set", "propose_save_live_rules_as_set", "propose_delete_rule_set"):
        assert n in names
    out = call(s, "propose_save_rule_set", {"set_id": "hub", "name": "Hub", "rules": [CID]})
    assert "cid.example.com" in out and not (chat_eng.config.sets_dir / "hub.json").exists()
    pid = chat_eng.open_proposals()[0]["id"]
    assert pid in out
    assert "waiting" in call(s, "check_proposal", {"proposal_id": pid})
    res = call(s, "apply_change", {"proposal_id": pid})
    assert '"saved"' in res and "hub" in res and "next" not in res and "confirm" not in res
    assert (chat_eng.config.sets_dir / "hub.json").exists()
    assert "saved" in call(s, "check_proposal", {"proposal_id": pid})
    assert "Hub" in call(s, "list_rule_sets", {})
    # live rules as a set, then delete
    apply_ok(chat_eng, [add(IOT)])
    out = call(s, "propose_save_live_rules_as_set", {"set_id": "now", "name": "Now"})
    pid2 = [p for p in chat_eng.open_proposals() if p["id"] in out][0]["id"]
    assert '"saved"' in call(s, "apply_change", {"proposal_id": pid2})
    out = call(s, "propose_delete_rule_set", {"set_id": "hub"})
    pid3 = [p for p in chat_eng.open_proposals() if p["id"] in out][0]["id"]
    assert '"deleted"' in call(s, "apply_change", {"proposal_id": pid3})
    assert not (chat_eng.config.sets_dir / "hub.json").exists()
    assert "Error" in call(s, "propose_save_rule_set", {"set_id": "no-rules", "name": "x", "rules": []})


def test_chat_apply_of_a_set_needs_chat_can_apply(eng):
    pytest.importorskip("mcp")
    s = _mcp_tools(eng)                       # chat_can_apply is off in this config
    names = [t.name for t in __import__("asyncio").run(s.list_tools())]
    assert "apply_change" not in names and "propose_save_rule_set" in names
    out = call(s, "propose_save_rule_set", {"set_id": "a", "name": "A", "rules": [CID]})
    assert "fw-agent approve" in out and "view_at" in out
    p = eng.open_proposals()[0]
    with pytest.raises(EngineError, match="chat_can_apply"):
        eng.approve_set_change(p["id"], "chat user", origin="chat")
    assert not (eng.config.sets_dir / "a.json").exists()


def test_chat_instructions_list_the_sets_and_say_how_they_work(chat_eng):
    pytest.importorskip("mcp")
    chat_eng.approve_set_change(chat_eng.propose_set_save("a", "Hub A", [CID])["id"], "owner")
    s = _mcp_tools(chat_eng)
    text = s.instructions if hasattr(s, "instructions") else s._mcp_server.instructions
    assert "Hub A" in text and "status page" in text and "outbound allow rules" in text


def test_chat_set_proposals_count_toward_the_flood_limit(chat_eng):
    pytest.importorskip("mcp")
    from fwagent import mcp_server
    s = _mcp_tools(chat_eng)
    for i in range(mcp_server.MAX_OPEN_CHAT_PROPOSALS):
        assert "Error" not in call(s, "propose_save_rule_set", {"set_id": f"s{i}", "name": f"S{i}", "rules": [CID]})
    assert "already waiting" in call(s, "propose_save_rule_set", {"set_id": "x", "name": "X", "rules": [CID]})
    assert "already waiting" in call(s, "propose_delete_rule_set", {"set_id": "s0"})


# ================================================================ final review fixes
DEV_RULE = {"id": "laptop-web", "title": "Laptop web", "devices": ["laptop"], "domains": ["example.com"],
            "ports": [443]}
LAPTOP = {"name": "laptop", "mac": "02:00:00:00:00:0a"}


def fp_cfg(tmp_path, **extra):
    body = raw(tmp_path, devices=[dict(LAPTOP)])
    for key, value in extra.items():
        if key in ("network", "admin"):
            body[key] = {**body.get(key, {}), **value}
        else:
            body[key] = value
    return parse_config(body)


FP_RULES = (Rule.from_dict(CID), Rule.from_dict(DEV_RULE), Rule.from_dict(TIME))


@pytest.mark.parametrize("extra", [
    {"log_blocked": False},
    {"admin": {"tcp_ports": [22, 2222], "web_port": 9090}},
    {"admin": {"wan_sources": "any", "wan_status_page": True}},
    {"devices": [dict(LAPTOP), {"name": "printer", "mac": "02:00:00:00:00:0b", "ip": "192.168.10.9"}]},
    {"network": {"dhcp_range": {"start": "192.168.10.50", "end": "192.168.10.60"}}},
    {"network": {"lan_address": "192.168.10.254/24"}},
    {"network": {"upstream_dns": ["8.8.8.8"]}},
])
def test_the_fingerprint_ignores_settings_the_rules_do_not_use(tmp_path, extra):
    assert rulesets.config_fingerprint(FP_RULES, fp_cfg(tmp_path)) == \
        rulesets.config_fingerprint(FP_RULES, fp_cfg(tmp_path, **extra))


@pytest.mark.parametrize("extra", [
    {"allow_quic": True},                                                       # CID is TCP 443
    {"devices": [{**LAPTOP, "mac": "02:00:00:00:00:0c"}]},                      # the rule's own device
    {"network": {"lan_interface": "eth9"}},                                     # every rule line names it
])
def test_the_fingerprint_follows_settings_the_rules_use(tmp_path, extra):
    assert rulesets.config_fingerprint(FP_RULES, fp_cfg(tmp_path)) != \
        rulesets.config_fingerprint(FP_RULES, fp_cfg(tmp_path, **extra))


def test_the_fingerprint_follows_the_rules_and_ignores_their_order(tmp_path):
    c = fp_cfg(tmp_path)
    assert rulesets.config_fingerprint(FP_RULES, c) == rulesets.config_fingerprint(tuple(reversed(FP_RULES)), c)
    assert rulesets.config_fingerprint(FP_RULES, c) != rulesets.config_fingerprint(FP_RULES[:2], c)


def test_a_routine_settings_change_keeps_saved_sets_usable(sw):
    saved(sw, "a", "A", [CID])
    sw.config.log_blocked = False
    sw.config.admin_tcp_ports = [22, 2222]
    assert sw.rule_sets()["sets"][1]["needs_saving_again"] is False
    switch(sw, "a")
    assert rule_ids(sw) == ["cid-services"]


def test_rule_sets_report_typed_rules_that_save_back_exactly(eng):
    saved(eng, "a", "A", [CID, TIME])
    listed = {s["id"]: s for s in eng.rule_sets()["sets"]}
    assert listed["no-rules"]["typed_rules"] == [] and listed["no-rules"]["needs_saving_again"] is False
    typed = listed["a"]["typed_rules"]
    assert [r["id"] for r in typed] == ["cid-services", "time-sync"]
    assert all(not (set(r) & {"created_at", "source"}) for r in typed)
    assert listed["a"]["rules"] and all(isinstance(x, str) for x in listed["a"]["rules"])   # still the plain text
    json.dumps(listed)
    before = rulesets.load(eng.config.sets_dir, "a", eng.config)
    eng.approve_set_change(eng.propose_set_save("b", "B", typed)["id"], "owner")
    assert rulesets.comparable(rulesets.load(eng.config.sets_dir, "b", eng.config).rules) == \
        rulesets.comparable(before.rules)


def test_rule_sets_mark_a_set_that_must_be_saved_again(eng, capsys):
    saved(eng, "a", "Hub A", [CID])
    assert eng.rule_sets()["sets"][1]["needs_saving_again"] is False
    eng.config.allow_quic = True
    listed = {s["id"]: s for s in eng.rule_sets()["sets"]}
    assert listed["a"]["needs_saving_again"] is True and listed["no-rules"]["needs_saving_again"] is False
    cli.cmd_status(eng, False)
    assert "Hub A (save again first)" in capsys.readouterr().out


def test_a_page_switch_history_entry_names_the_set(sw):
    saved(sw, "fr-1-4", "FR 1.4 Hub Rules", [CID])
    entry = switch(sw, "fr-1-4")
    for e in (entry, sw.store.history()[-1]):
        assert e["kind"] == "switch" and e["set_id"] == "fr-1-4" and e["set_name"] == "FR 1.4 Hub Rules"


def test_propose_extra_fields_are_an_allow_list(sw):
    for bad in ({"id": "x"}, {"base_hash": "x"}, {"ops": []}, {"anything": 1}):
        with pytest.raises(ValueError):
            sw.propose([add(CID)], "x", _extra=bad)
    assert sw.store.list_proposals() == []


def sets_instructions(e):
    s = _mcp_tools(e)
    text = s.instructions if hasattr(s, "instructions") else s._mcp_server.instructions
    return text.split("Saved rule sets:", 1)[1]


def test_chat_instructions_say_the_owner_approves_a_set_at_the_gateway(eng):
    pytest.importorskip("mcp")
    part = sets_instructions(eng)                     # chat_can_apply is off
    assert "apply_change" not in part and "fw-agent approve" in part and "list_rule_sets" in part


def test_chat_instructions_say_apply_change_when_chat_can_apply(chat_eng):
    pytest.importorskip("mcp")
    part = sets_instructions(chat_eng)
    assert "apply_change" in part and "fw-agent approve" not in part and "list_rule_sets" in part


def test_a_dry_run_removes_its_sets_copy_at_exit(cfg, tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw(tmp_path)))
    rulesets.write(tmp_path / "sets", make_set("a", "A", [CID]))
    at_exit = []
    monkeypatch.setattr(cli.atexit, "register", lambda fn, *a, **k: at_exit.append((fn, a, k)))
    eng = cli.make_engine(dry_args(cfg_file))
    copy = Path(eng.config.sets_dir)
    assert (copy / "a.json").exists() and at_exit
    for fn, a, k in at_exit:
        fn(*a, **k)
    assert not copy.exists() and (tmp_path / "sets" / "a.json").exists()


def test_a_dry_run_copes_with_any_copy_error(cfg, tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(raw(tmp_path)))

    def broken(*a, **k):
        raise OSError("disk trouble")
    monkeypatch.setattr(cli.shutil, "copytree", broken)
    eng = cli.make_engine(dry_args(cfg_file))
    assert Path(eng.config.sets_dir) != tmp_path / "sets"
