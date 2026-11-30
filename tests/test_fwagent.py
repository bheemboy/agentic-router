import shutil
import subprocess
from pathlib import Path

import pytest

from fwagent.compiler import _domain_set_map, compile_dnsmasq, compile_nft, domain_set_base
from fwagent.config import parse_config
from fwagent.engine import Engine, EngineError, System
from fwagent.policy import Policy, PolicyError, Store, apply_ops, validate_policy
from fwagent.web import check_password, hash_password, render_overview, render_rule

YT = {"op": "add_rule", "rule": {"id": "youtube", "title": "YouTube", "service": "youtube"}}
NTP = {"op": "add_rule", "rule": {"id": "ntp-global", "title": "NTP to ntp.global.net",
                                   "domains": ["ntp.global.net"], "protocol": "udp", "ports": [123]}}


@pytest.fixture
def cfg(tmp_path):
    return parse_config({
        "network": {"wan_interface": "eth0", "lan_interface": "eth1", "lan_address": "192.168.10.1/24",
                    "dhcp_range": {"start": "192.168.10.100", "end": "192.168.10.200"}},
        "devices": [{"name": "office-pc-1", "mac": "AA:BB:CC:DD:EE:01"}],
        "paths": {"state_dir": str(tmp_path / "state"), "nft_file": str(tmp_path / "fw.nft"),
                  "dnsmasq_file": str(tmp_path / "dnsmasq.d" / "fwagent.conf")},
    })


@pytest.fixture
def engine(cfg):
    return Engine(cfg, Store(cfg.state_dir), System(dry_run=True))


def test_compiled_ruleset_is_valid_nft(cfg, tmp_path):
    p = apply_ops(Policy(), [YT, NTP,
        {"op": "add_rule", "rule": {"id": "office-net", "title": "x", "cidrs": ["203.0.113.0/24", "2001:db8::/32"],
                                    "protocol": "both", "ports": [5000, 5001], "devices": ["office-pc-1"]}},
        {"op": "add_rule", "rule": {"id": "ssh-out", "title": "ssh anywhere", "ports": [22]}},
        {"op": "add_rule", "rule": {"id": "laptop-all", "title": "everything", "cidrs": ["0.0.0.0/0"], "protocol": "both", "devices": ["office-pc-1"]}},
    ])
    validate_policy(p, cfg)
    f = tmp_path / "t.nft"
    f.write_text(compile_nft(p, cfg))
    if not shutil.which("nft"):
        pytest.skip("nft not installed")
    res = subprocess.run(["nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if "Operation not permitted" in res.stderr:
        pytest.skip("no permission for nft -c")
    assert res.returncode == 0, res.stderr


def test_empty_policy_still_has_protected_rules(cfg):
    text = compile_nft(Policy(), cfg)
    assert "policy drop" in text
    assert 'tcp dport { 22, 8080 } accept comment "protected: admin access from LAN"' in text
    assert "masquerade" in text and "redirect to :53" in text


def test_subdomain_lines_carry_parent_sets(cfg):
    p = apply_ops(Policy(), [YT, {"op": "add_rule", "rule": {"id": "google", "title": "g", "domains": ["google.com"], "ports": [443]}}])
    m = _domain_set_map(p)
    g, y = domain_set_base(p.get("google")), domain_set_base(p.get("youtube"))
    assert m["accounts.google.com"] == sorted([g, y])
    assert m["google.com"] == [g]
    assert "nftset=/ntp" not in compile_dnsmasq(p, cfg)


@pytest.mark.parametrize("rule,msg", [
    ({"id": "x", "title": "t", "domains": ["*.evil.com"], "ports": [443]}, "not a valid domain"),
    ({"id": "x", "title": "t", "domains": ["https://a.com/"], "ports": [443]}, "not a valid domain"),
    ({"id": "x", "title": "t", "cidrs": ["192.168.10.0/28"]}, "inside your LAN"),
    ({"id": "x", "title": "t", "service": "youtube", "devices": ["nobody"]}, "unknown device"),
    ({"id": "x", "title": "t", "domains": ["a.com"], "cidrs": ["1.1.1.1"]}, "not both"),
    ({"id": "Bad ID", "title": "t", "ports": [1]}, "rule id"),
    ({"id": "x", "title": "t"}, "needs a service"),
    ({"id": "x", "title": "t", "service": "netflix"}, "unknown service"),
])
def test_validation_rejects(cfg, rule, msg):
    with pytest.raises(PolicyError, match=msg):
        validate_policy(apply_ops(Policy(), [{"op": "add_rule", "rule": rule}]), cfg)


def test_unknown_fields_rejected():
    with pytest.raises(PolicyError, match="unknown rule fields"):
        apply_ops(Policy(), [{"op": "add_rule", "rule": {"id": "x", "title": "t", "nft": "accept"}}])


def test_warnings_for_wide_open_rules(cfg):
    p = apply_ops(Policy(), [{"op": "add_rule", "rule": {"id": "x", "title": "all", "cidrs": ["0.0.0.0/0"]}}])
    assert any("any internet address" in w for w in validate_policy(p, cfg))


def test_propose_apply_confirm_undo(engine):
    prop = engine.propose([NTP], "allow ntp", "Allow NTP to ntp.global.net")
    assert prop["diff"][0].startswith("ADD")
    entry = engine.apply(prop["id"], approved_by="t")
    assert engine.pending_change()["id"] == entry["id"]
    # a second change is blocked until the first is confirmed
    p2 = engine.propose([YT], "yt")
    with pytest.raises(EngineError, match="waiting for confirmation"):
        engine.apply(p2["id"], approved_by="t")
    engine.confirm(entry["id"])
    stale = engine.propose([{"op": "remove_rule", "id": "ntp-global"}], "drop ntp")
    e2 = engine.apply(p2["id"], approved_by="t")
    engine.confirm(e2["id"])
    with pytest.raises(EngineError, match="changed since"):
        engine.apply(stale["id"], approved_by="t")
    p3 = engine.propose([{"op": "replace_all", "rules": [YT["rule"]]}], "only youtube")
    assert any(l.startswith("REMOVE") for l in p3["diff"])
    e3 = engine.apply(p3["id"], approved_by="t")
    engine.confirm(e3["id"])
    assert [r.id for r in engine.policy().rules] == ["youtube"]
    undo = engine.propose_undo(e3["id"])
    e4 = engine.apply(undo["id"], approved_by="t")
    engine.confirm(e4["id"])
    assert sorted(r.id for r in engine.policy().rules) == ["ntp-global", "youtube"]
    assert Path(engine.config.nft_path).exists() and Path(engine.config.dnsmasq_path).exists()


def test_rollback_restores_previous(engine):
    e1 = engine.apply(engine.propose([NTP], "ntp")["id"], approved_by="t")
    engine.confirm(e1["id"])
    e2 = engine.apply(engine.propose([YT], "yt")["id"], approved_by="t")
    engine.rollback(e2["id"], reason="test")
    assert [r.id for r in engine.policy().rules] == ["ntp-global"]
    assert "r_youtube" not in Path(engine.config.nft_path).read_text()
    with pytest.raises(EngineError, match="too late"):
        engine.confirm(e2["id"])
    assert engine.pending_change() is None


def test_password_hash():
    h = hash_password("s3cret")
    assert check_password("s3cret", h) and not check_password("nope", h)


def test_web_renders_and_escapes(engine):
    import json
    with pytest.raises(PolicyError, match="title"):
        engine.propose([{"op": "add_rule", "rule": {"id": "x", "title": "<script>alert(1)</script>",
                                                    "domains": ["a.com"], "ports": [443]}}], "t")
    e = engine.apply(engine.propose([{"op": "add_rule", "rule": {"id": "x", "title": "Site",
                                                               "domains": ["a.com"], "ports": [443]}}], "t")["id"], approved_by="t")
    engine.confirm(e["id"])
    # even if a bad title were already stored on disk, it must be escaped when shown
    pol = json.loads(engine.store.policy_path.read_text())
    pol["rules"][0]["title"] = "<script>alert(1)</script>"
    engine.store.policy_path.write_text(json.dumps(pol))
    st = engine.status()
    html = render_overview(st) + (render_rule(st, "x", "") or "")
    assert "<script>alert" not in html and "&lt;script&gt;" in html


def test_cli_free_text_becomes_do(monkeypatch):
    from fwagent import cli
    seen = {}
    monkeypatch.setattr(cli, "cmd_do", lambda engine, text, yes: seen.setdefault("text", text) and 0)
    monkeypatch.setattr(cli, "make_engine", lambda args: type("E", (), {"sys": System(dry_run=True)})())
    cli.main(["--config", "x.yaml", "allow", "NTP", "to", "ntp.global.net"])
    assert seen["text"] == "allow NTP to ntp.global.net"
