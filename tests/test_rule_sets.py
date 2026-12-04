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
