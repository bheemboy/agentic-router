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
