import pytest
from fwagent.policy import Policy, PolicyError, apply_ops, inverse_ops, validate_policy
from test_review_fixes import make_cfg


def mapping(protocol, wan_port, ip, destination_port):
    return dict(op="set_port_forward", protocol=protocol, wan_port=wan_port,
                ip=ip, destination_port=destination_port)


def test_protocols_share_wan_port_and_round_trip(tmp_path):
    cfg, _ = make_cfg(tmp_path)
    initial = Policy.from_dict({"rdp_forwards": [{"wan_port": 3389, "ip": "192.168.10.2"}]})
    updated = apply_ops(initial, [mapping("udp", 3389, "192.168.10.3", 1900),
                                  mapping("tcp", 3389, "192.168.10.4", 443)])
    validate_policy(updated, cfg)
    assert Policy.from_dict(updated.to_dict()) == updated
    assert apply_ops(updated, inverse_ops(initial, updated)) == initial
    with pytest.raises(PolicyError):
        apply_ops(updated, [dict(op="remove_rdp_forward", wan_port=3389)])


@pytest.mark.parametrize("proto,wan,dest", [
    ("tcp", 22, 2222), ("tcp", 8080, 80), ("udp", 68, 5000), ("icmp", 5050, 80),
    ("udp", 0, 80), ("tcp", 3390, False), ("udp", 6000, 65536),
])
def test_protected_or_invalid_endpoint(tmp_path, proto, wan, dest):
    cfg, _ = make_cfg(tmp_path)
    with pytest.raises(PolicyError):
        validate_policy(apply_ops(Policy(), [mapping(proto, wan, "192.168.10.3", dest)]), cfg)


def test_forwarding_via_chat_and_browser(tmp_path):
    import asyncio
    from test_review_fixes import _mcp_tools, apply_ok
    from test_wan_admin import page
    pytest.importorskip("mcp")
    get = page(tmp_path)
    try:
        eng = get.eng
        eng.config.lan_address = "192.168.10.1/24"
        chat = _mcp_tools(eng)
        ops = [mapping("udp", 9000, "192.168.10.10", 8888), mapping("tcp", 9000, "192.168.10.11", 443)]
        proposal = asyncio.run(chat.call_tool("propose_change", {"summary":"Map two services", "ops":ops}))
        assert "UDP 9000" in str(proposal) and "192.168.10.10:8888" in str(proposal)
        applied = apply_ok(eng, ops)
        assert get("/port-forwarding", auth=None)[0] == 401
        status, _, body = get("/port-forwarding")
        assert status == 200 and "Let in from the internet" in body and "RDP" not in body
        assert "UDP port 9000" in body and "192.168.10.10 on port 8888" in body
        assert len(eng.status()["port_forwards"]) == 2
        eng.sys.log.clear()
        apply_ok(eng, [dict(op="remove_port_forward", protocol="udp", wan_port=9000)])
        assert len(eng.status()["port_forwards"]) == 1
        assert ["conntrack", "-D", "-f", "ipv4", "-p", "udp", "--orig-port-dst", "9000",
                "--dst-nat", "192.168.10.10", "--reply-port-src", "8888"] in eng.sys.log
        assert ["conntrack","-F"] not in eng.sys.log
        eng.apply(eng.propose_undo(applied["id"])["id"], approved_by="tester")
        assert not eng.policy().port_forwards
    finally:
        get.server.shutdown()
        get.server.server_close()
