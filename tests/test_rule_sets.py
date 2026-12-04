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
