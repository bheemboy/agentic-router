import pytest
from fwagent.policy import Policy, PolicyError, apply_ops, validate_policy, describe_diff, inverse_ops
from fwagent.compiler import compile_nft
from test_review_fixes import make_cfg, FakeSystem, apply_ok
from fwagent.engine import Engine, UndoConflict
from fwagent.policy import Store


def forward(port, ip):
    return {"op": "set_rdp_forward", "wan_port": port, "ip": ip}


def test_forwards_roundtrip_and_protected_ports(tmp_path):
    cfg, _ = make_cfg(tmp_path)
    p = apply_ops(Policy(), [forward(3390, "192.168.10.3"), forward(3391, "192.168.10.4")])
    validate_policy(p, cfg)
    assert Policy.from_dict(p.to_dict()) == p
    assert apply_ops(p, inverse_ops(Policy(), p)) == Policy()
    assert "3390" in describe_diff(Policy(), p)[0]
    rules = compile_nft(p, cfg)
    assert "dnat ip to 192.168.10.3:3389" in rules
    for port, ip in [(22, "192.168.10.2"), (cfg.web_port, "192.168.10.2"), (3389, cfg.lan_ip),
                     (3389, "192.168.10.255"), (3389, "10.10.10.10"), (True, "192.168.10.2")]:
        with pytest.raises(PolicyError):
            validate_policy(apply_ops(Policy(), [forward(port, ip)]), cfg)


def test_rdp_undo_and_failed_apply(tmp_path):
    cfg, _ = make_cfg(tmp_path)
    engine = Engine(cfg, Store(cfg.state_dir), FakeSystem())
    added = apply_ok(engine, [forward(3391, "192.168.10.10")])
    baseline = cfg.nft_path.read_bytes()
    proposed = engine.propose([forward(3391, "192.168.10.11")], "Move RDP")
    engine.apply(proposed["id"], approved_by="test")
    engine.boot_recover()
    assert engine.policy().rdp_forwards == {3391: "192.168.10.10"}
    assert cfg.nft_path.read_bytes() == baseline
    apply_ok(engine, [forward(3391, "192.168.10.12")])
    with pytest.raises(UndoConflict):
        engine.propose_undo(added["id"])
    apply_ok(engine, [{"op": "remove_rdp_forward", "wan_port": 3391}])
    assert not engine.status()["rdp_forwards"]


def test_chat_and_website_show_configured_forwards(tmp_path):
    import asyncio
    from test_review_fixes import _mcp_tools
    from test_wan_admin import page
    get = page(tmp_path)
    try:
        get.eng.config.lan_address = "192.168.10.1/24"
        ops = [forward(3390, "192.168.10.10")]
        pytest.importorskip("mcp")
        chat = _mcp_tools(get.eng)
        proposal = asyncio.run(chat.call_tool("propose_change", {"summary": "Allow RDP", "ops": ops}))
        assert "any WAN source on TCP 3390" in str(proposal)
        apply_ok(get.eng, ops)
        reply = asyncio.run(chat.call_tool("get_status", {}))
        assert "rdp_forwards" in str(reply) and "192.168.10.10" in str(reply)
        assert get("/rdp", auth=None)[0] == 401
        status, _, body = get("/rdp")
        assert status == 200 and "TCP port 3390" in body and "192.168.10.10 on port 3389" in body
        get.eng.sys.log.clear()
        apply_ok(get.eng, [forward(3390, "192.168.10.11")])
        assert ["conntrack", "-F"] not in get.eng.sys.log
        assert ["conntrack", "-D", "-f", "ipv4", "-p", "tcp", "--orig-port-dst", "3390",
                "--dst-nat", "192.168.10.10", "--reply-port-src", "3389"] in get.eng.sys.log
    finally:
        get.server.shutdown()
        get.server.server_close()
