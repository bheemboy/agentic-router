from datetime import datetime
from unittest.mock import patch

from fwagent.lan_view import render_network, render_queries, recent_queries


def test_reservation_lease_query_and_lookup(tmp_path):
    conf, leases, log = [tmp_path / p for p in ("conf", "leases", "log")]
    conf.write_text("dhcp-host=00:11:22:33:44:55,192.168.10.120,client-a\n")
    leases.write_text("1 00:11:22:33:44:55 192.168.10.120 client-a *\n0 aa:bb:cc:dd:ee:ff 192.168.10.122 laptop *\n")
    now = datetime(2026, 11, 29, 12)
    log.write_text("Nov 29 11:59:59 dnsmasq[1]: query[A] <example> from 192.168.10.120\nNov 29 11:59:58 dnsmasq[1]: query[AAAA] static.example from 192.168.10.200\nNov 29 10:00:00 dnsmasq[1]: query[A] old.example from 192.168.10.120\n")
    args = (conf, leases, log, "192.168.10.1")
    overview = render_network(conf, leases, "192.168.10.0/24", None, "192.168.10.1", now=now)
    assert all(s in overview for s in ("client-a", "laptop", "192.168.10.120", "Fixed address"))
    with patch("fwagent.lan_view.lookup", return_value=("Answered", ["192.168.10.120"])) as check:
        detail = render_queries(*args, selected="192.168.10.120", now=now, hostname="client-a")
        check.assert_called_once_with("client-a", "192.168.10.1")
    assert "Matches reservation" in detail and "&lt;example&gt;" in detail
    assert "old.example" not in detail and "static.example" not in detail


def test_missing_inputs_are_visible(tmp_path):
    missing = tmp_path / "absent"
    assert "unavailable" in render_network(missing, missing, "192.168.10.0/24", None, "192.168.10.1")


def test_dns_only_client_can_request_reverse_lookup(tmp_path):
    conf, leases, log = [tmp_path / p for p in ("conf", "leases", "log")]
    conf.touch()
    leases.touch()
    log.write_text("Nov 29 11:59:59 dnsmasq[1]: query[A] hub.example from 192.168.10.200\n")
    with patch("fwagent.lan_view.lookup", return_value=("Answered", ["client.example"])) as check:
        detail = render_queries(conf, leases, log, "192.168.10.1", selected="192.168.10.200",
                            reverse=True, hostname=None, now=datetime(2026, 11, 29, 12))
        check.assert_called_once_with("200.10.168.192.in-addr.arpa", "192.168.10.1", "PTR")
    assert "client.example" in detail


def test_lookup_distinguishes_dns_results():
    from fwagent.lan_view import lookup
    with patch("fwagent.lan_view.subprocess.run") as run:
        run.return_value.stdout = ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 7\n"
        assert lookup("client-a", "192.168.10.1") == ("Name not found", [])
        run.return_value.stdout = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 7\nclient-a. 0 IN A 192.168.10.120\n"
        assert lookup("client-a", "192.168.10.1") == ("Answered", ["192.168.10.120"])


def test_static_dns_visible_without_dhcp_or_queries(tmp_path):
    from fwagent.web import page
    conf, leases, log = (tmp_path / key for key in ("conf", "leases", "log"))
    conf.write_text("host-record=client-a,192.168.10.2\n")
    leases.touch()
    log.touch()
    body = render_network(conf, leases, "192.168.10.0/24", None, "192.168.10.1")
    assert "Local names" in body and "/network/lookup/client-a" in body
    assert "ask claude" not in page("DHCP and DNS", "lan", body).lower()


def test_one_dhcp_row_for_a_changed_reservation(tmp_path):
    conf, leases, log = (tmp_path / key for key in ("conf", "leases", "log"))
    conf.write_text("dhcp-host=02:11:22:33:44:55,192.168.10.2,laptop\n")
    leases.write_text("0 02:11:22:33:44:55 192.168.10.168 laptop *\n")
    html = render_network(conf, leases, "192.168.10.0/24", None, "192.168.10.1")
    assert "Differs from the fixed address" in html
    assert html.count("02:11:22:33:44:55") == 1
    assert 'href="/activity/dns/192.168.10.168"' in html
    assert "192.168.10.2" in html and "DNS query log unavailable" not in html


def test_history_notice_depends_on_time_coverage(tmp_path, monkeypatch):
    path = tmp_path / "log"
    monkeypatch.setattr("fwagent.lan_view.LOG_BYTES", 220)
    now = datetime(2026, 11, 29, 12)
    for stamp, expected in (("11:44:00", []), ("11:55:00", ["Earlier queries may be missing."])):
        path.write_text("x" * 220 + "\n" + f"Nov 29 {stamp} dnsmasq[1]: started\n" +
                        "Nov 29 11:59:59 dnsmasq[1]: query[A] test from 192.168.10.2\n")
        warnings = []
        assert len(recent_queries(path, now, warnings)) == 1
        assert warnings == expected


def test_overrides_only_queries_configured_names(tmp_path):
    conf, empty = tmp_path / "conf", tmp_path / "empty"
    conf.write_text("host-record=laptop,192.168.10.2\n")
    empty.touch()
    with patch("fwagent.lan_view.lookup", return_value=("Answered", ["192.168.10.3"])) as check:
        render_network(conf, empty, "192.168.10.0/24", None, "192.168.10.1", hostname="other")
        check.assert_not_called()
        answer = render_network(conf, empty, "192.168.10.0/24", None, "192.168.10.1", hostname="laptop")
        check.assert_called_once_with("laptop", "192.168.10.1")
        assert "192.168.10.3 (differs from configured IP)" in answer
