from fwagent.policy import Policy, apply_ops, inverse_ops, describe_diff, validate_policy
from fwagent.compiler import compile_dnsmasq
from fwagent.config import load_config
from pathlib import Path

RES = dict(op="set_reservation", mac="02:00:00:00:00:01", hostname="test-client", ip="192.168.10.3")
DNS = dict(op="set_dns", hostname="test-client", ip="192.168.10.3")


def test_combined_and_independent_records():
    cfg = load_config(Path(__file__).resolve().parents[1] / "config.example.yaml")
    empty = Policy()
    policy = apply_ops(empty, [RES, DNS])
    validate_policy(policy, cfg)
    assert Policy.from_dict(policy.to_dict()) == policy
    out = compile_dnsmasq(policy, cfg)
    assert "dhcp-host=02:00:00:00:00:01,192.168.10.3,test-client" in out
    assert "host-record=test-client,192.168.10.3" in out
    assert len(describe_diff(empty, policy)) == 2
    assert apply_ops(policy, inverse_ops(empty, policy)) == empty
    dns_only = apply_ops(policy, [dict(op="remove_reservation", mac=RES["mac"])])
    assert "host-record=test-client,192.168.10.3" in compile_dnsmasq(dns_only, cfg)
    assert apply_ops(dns_only, [dict(op="replace_all", rules=[])]) == dns_only


import pytest
from test_review_fixes import FakeSystem, make_cfg, apply_ok, _mcp_tools
from fwagent.engine import Engine, EngineError, UndoConflict
from fwagent.policy import Store, PolicyError


@pytest.fixture
def gateway(tmp_path):
    cfg, _ = make_cfg(tmp_path)
    cfg.dhcp_range = ("192.168.10.100", "192.168.10.200")
    engine = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    engine.lease_file = tmp_path / "leases"
    engine.lease_file.touch()
    engine.hosts_file = tmp_path / "hosts"
    engine.hosts_file.write_text("192.168.10.2 other-device\n")
    return engine


def test_lease_collision_rechecked_at_apply(gateway):
    assert gateway.lan_inventory()["next_low_ip"] == RES["ip"]
    prop = gateway.propose([RES, DNS], "Assign a client address")
    gateway.lease_file.write_text("0 02:00:00:00:00:bb 192.168.10.3 other *\n")
    with pytest.raises(PolicyError, match="in use"):
        gateway.apply(prop["id"], approved_by="tester")
    assert gateway.lan_inventory()["next_low_ip"] == "192.168.10.4"


def test_rollback_and_undo_preserve_independent_records(gateway):
    first = apply_ok(gateway, [DNS])
    prop = gateway.propose([RES], "Add reservation")
    gateway.apply(prop["id"], approved_by="tester")
    gateway.boot_recover()
    assert not gateway.policy().reservations
    assert gateway.policy().dns_records == {"test-client": DNS["ip"]}
    apply_ok(gateway, [dict(DNS, ip="192.168.10.5")])
    with pytest.raises(UndoConflict):
        gateway.propose_undo(first["id"])
    apply_ok(gateway, [dict(DNS, ip=DNS["ip"])])
    apply_ok(gateway, [RES])
    undo = gateway.propose_undo(first["id"])
    gateway.apply(undo["id"], approved_by="tester")
    assert not gateway.policy().dns_records and gateway.policy().reservations


def test_restart_failure_restores_both_records(gateway):
    apply_ok(gateway, [RES, DNS])
    before = gateway.config.dnsmasq_path.read_bytes()
    gateway.sys.fail = [(["systemctl", "restart", "dnsmasq"], 1)]
    prop = gateway.propose([dict(RES, ip="192.168.10.4"), dict(DNS, ip="192.168.10.4")], "Move client")
    with pytest.raises(EngineError):
        gateway.apply(prop["id"], approved_by="tester")
    assert gateway.config.dnsmasq_path.read_bytes() == before
    assert gateway.policy().dns_records["test-client"] == DNS["ip"]


@pytest.mark.parametrize("ops", [
    [dict(RES, ip="192.168.10.1")], [dict(DNS, ip="192.168.10.255")],
    [dict(DNS, hostname="bad\nhost")], [dict(RES, mac="ff:ff:ff:ff:ff:ff")],
    [dict(DNS, ip="8.8.8.8")], [RES, dict(RES, mac="02:00:00:00:00:bb")],
    [RES, dict(DNS, ip="192.168.10.8")], [dict(RES, ip="192.168.10.2")],
])
def test_invalid_inputs_rejected(gateway, ops):
    with pytest.raises(PolicyError):
        gateway.propose(ops, "invalid")


def test_chat_proposes_combined_change_without_applying(gateway):
    import asyncio
    pytest.importorskip("mcp")
    server = _mcp_tools(gateway)
    inventory = asyncio.run(server.call_tool("get_lan_inventory", {}))
    assert "next_low_ip" in str(inventory)
    result = str(asyncio.run(server.call_tool("propose_change", {"ops": [RES, DNS], "summary": "Register client"})))
    assert "DHCP reservation" in result and "local DNS record" in result
    assert gateway.policy() == Policy()
