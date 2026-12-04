import json
from fwagent.web import page
from test_wan_admin import page as served
from test_review_fixes import live_engine, apply_ok, NTP


def test_page_state_follows_the_gateway(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    assert eng.page_state() == "off"
    (eng.store.dir / "init-confirmed").write_text("x")
    assert eng.page_state() == "attention"            # activated, table not loaded
    apply_ok(eng, [NTP])
    assert eng.page_state() == "protecting"
    eng._table_state = lambda: None                   # the query failed
    assert eng.page_state() == "attention"
    del eng._table_state
    (eng.store.dir / "off-pending").write_text("x")
    assert eng.page_state() == "off"


def test_page_state_never_says_protecting_on_an_error(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    eng.needs_repair = lambda: [{"id": "a"}]
    assert eng.page_state() == "attention"
    eng.needs_repair = lambda: 1 / 0
    assert eng.page_state() == "attention"


def test_settings_view_uses_the_confirmed_admin_record(tmp_path):
    eng = live_engine(tmp_path)
    record = dict(eng._admin_settings(), admin_tcp_ports=[2222])
    (eng.store.dir / "init-confirmed").write_text(json.dumps({"admin": record}))
    view = eng.settings_view()
    assert view["admin_in_force"] and view["admin"]["admin_tcp_ports"] == [2222]
    assert view["admin_differs"] and view["admin_why_not"] is None


def test_settings_view_without_a_record_or_when_off(tmp_path):
    eng = live_engine(tmp_path)                        # marker is "x": no record
    view = eng.settings_view()
    assert not view["admin_in_force"] and view["admin_why_not"] == "no_record"
    assert view["admin"]["lan_if"] == eng.config.lan_if
    (eng.store.dir / "init-confirmed").unlink()
    view = eng.settings_view()
    assert view["admin_why_not"] == "off" and view["built_matches"] is None


def test_settings_view_notices_an_edit_that_is_not_built_in(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    assert eng.settings_view()["built_matches"] is True
    eng.config.log_blocked = not eng.config.log_blocked   # changes the compiled rules
    assert eng.settings_view()["built_matches"] is False
    eng.config.nft_path.unlink()
    assert eng.settings_view()["built_matches"] is None


def test_settings_view_has_no_secrets(tmp_path):
    eng = live_engine(tmp_path)
    eng.config.web_password_hash, eng.config.web_user = "pbkdf2_sha256$1$aa$bb", "secret-user"
    text = json.dumps(eng.settings_view(), default=str)
    assert "pbkdf2" not in text and "secret-user" not in text and str(eng.config.state_dir) not in text


def test_status_counts_lan_records(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [dict(op="set_dns", hostname="printer", ip="192.168.10.9")])
    st = eng.status()
    assert st["dns_name_count"] == 1 and st["reservation_count"] == 0


def test_menu_order_and_hints():
    html = page("Overview", "overview", "", state="protecting")
    order = [html.index(f'href="{h}"') for h in ("/", "/firewall", "/network", "/activity", "/settings", "/raw")]
    assert order == sorted(order)
    for hint in ("Is it working?", "What is open", "Devices and names", "What happened", "How it is set up",
                 "For the curious", "View only"):
        assert hint not in html, hint
    assert html.count("<small>") == 0
    assert "/blocked" not in html and "/dhcp" not in html and "/history" not in html


def test_pill_text_per_state():
    assert ">Protecting<" in page("t", "", "", state="protecting")
    assert ">Off<" in page("t", "", "", state="off")
    assert ">Needs attention<" in page("t", "", "", state="attention")
    assert "Protecting" not in page("t", "", "")


def test_intro_escapes():
    from fwagent.web import intro
    assert intro("<a>", "b&c") == '<div class="intro"><h1>&lt;a&gt;</h1><p>b&amp;c</p></div>'


def test_served_pages_carry_the_pill_and_errors_do_not(tmp_path):
    get = served(tmp_path, table=False)
    try:
        assert ">Needs attention<" in get("/raw")[2]
        status, _, body = get("/nope")
        assert status == 404 and "Needs attention" not in body and "Protecting" not in body
    finally:
        get.server.shutdown(); get.server.server_close()


from fwagent.web import render_overview

FWD = dict(op="set_port_forward", protocol="udp", wan_port=5000, ip="192.168.10.10", destination_port=6000)
NOTHING = "No port forwards."


def test_overview_lists_what_is_let_in(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    html = render_overview(eng.status())
    assert NOTHING in html and 'class="tile"' not in html
    assert "1 rule" in html and "blocked since the last change" in html and "Always on" not in html
    assert "AI can" not in html and "0 port forwards" in html
    assert html.index("Allowed out to the internet") < html.index("Let in from the internet") < html.index("Everything else")
    apply_ok(eng, [FWD])
    html = render_overview(eng.status())
    assert "UDP port 5000" in html and "192.168.10.10 port 6000" in html and "Open to all" in html
    assert NOTHING not in html and "1 port forward<" in html


def test_overview_lists_only_port_forwards_as_ways_in(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])                               # protecting: rules loaded
    st = eng.status()
    st["wan_admin"] = dict(st["wan_admin"], ssh_sources="any address", status_page=True)
    html = render_overview(st)
    assert NOTHING in html and "SSH with a key" not in html and "Set by the owner" not in html
    assert "This status page" not in html and "Admin access from the WAN side" not in html


def test_overview_escapes_rule_text(tmp_path):
    st = live_engine(tmp_path).status()
    st["rules"] = [dict(id="x", title="<script>1</script>", plain="t: <i>p</i>", enabled=True, devices=[],
                        domain_count=0, domains=[], learned_ips=0, bytes=0, cidrs=[], created_at=None, source="")]
    html = render_overview(st)
    assert "<script>1" not in html and "<i>p" not in html


def test_needs_a_person_only_when_needed(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    assert "Needs a person" not in render_overview(eng.status())
    eng.propose([FWD], summary="<b>forward</b>", via="chat")
    html = render_overview(eng.status())
    assert "Needs a person" in html and "&lt;b&gt;forward&lt;/b&gt;" in html and "<b>forward</b>" not in html
    assert html.index("Needs a person") < html.index("What is open")


def test_firewall_page_and_its_old_addresses(tmp_path):
    get = served(tmp_path)
    try:
        get.eng.config.lan_address = "192.168.10.1/24"   # the fixture's LAN is 127.0.0.1/8
        apply_ok(get.eng, [FWD])
        for path in ("/firewall", "/port-forwarding", "/rdp"):
            assert get(path, auth=None)[0] == 401
            status, _, body = get(path)
            assert status == 200 and "Let in from the internet" in body and "Always on" not in body
            assert "is passed to 192.168.10.10 on port 6000" in body
    finally:
        get.server.shutdown(); get.server.server_close()


def test_firewall_page_escapes_rule_text(tmp_path):
    from fwagent.web import render_firewall
    eng = live_engine(tmp_path)
    st = eng.status()
    st["rules"] = [dict(id="x", title="<script>1</script>", plain="<i>p</i>", enabled=True, devices=["<u>d</u>"],
                        domain_count=0, domains=[], learned_ips=0, bytes=0, cidrs=[], created_at=None, source="")]
    html = render_firewall(st)
    assert "<script>1" not in html and "<i>p" not in html and "<u>d" not in html


def test_firewall_page_escapes_let_in_values(tmp_path):
    from fwagent.web import render_firewall
    st = live_engine(tmp_path).status()
    st["wan_admin"] = dict(st.get("wan_admin") or {}, ssh_sources="<img src=x>", status_page=True)
    st["port_forwards"] = [dict(protocol="tcp", wan_port=1, ip="<b>9</b>", destination_port=2)]
    html = render_firewall(st, dict(admin_tcp_ports=[22], web_port="<s>"))
    assert "<img" not in html and "<b>9" not in html and "<s>" not in html
    assert "&lt;b&gt;9&lt;/b&gt;" in html


def test_firewall_has_no_always_on_card(tmp_path):
    from fwagent.web import render_firewall, firewall_admin
    eng = live_engine(tmp_path)
    record = dict(eng._admin_settings(), admin_tcp_ports=[2222], web_port=8765)
    (eng.store.dir / "init-confirmed").write_text(json.dumps({"admin": record}))
    view = eng.settings_view()
    assert view["admin_in_force"]
    html = render_firewall(eng.status(), firewall_admin(view))
    assert "Always on" not in html and "SSH on port" not in html and "AI can" not in html
    assert "Admin access from the internet side" not in html


from datetime import datetime
from unittest.mock import patch


def test_network_page_content(tmp_path):
    from fwagent.lan_view import render_network
    conf, leases = tmp_path / "conf", tmp_path / "leases"
    conf.write_text("dhcp-host=00:11:22:33:44:55,192.168.10.120,client-a\nhost-record=client-a,192.168.10.120\n")
    leases.write_text("1 00:11:22:33:44:55 192.168.10.120 client-a *\n")
    html = render_network(conf, leases, "192.168.10.0/24", ("192.168.10.100", "192.168.10.200"),
                          "192.168.10.1", now=datetime(2026, 11, 29, 12))
    for text in ("Devices", "Local names", "Fixed address", "Hardware address", "Addresses handed out",
                 'href="/activity/dns/192.168.10.120"', 'href="/network/lookup/client-a"'):
        assert text in html
    assert "Host Overrides" not in html and "Reserved IP" not in html and 'href="/dns/' not in html and 'href="/dhcp' not in html
    with patch("fwagent.lan_view.lookup", return_value=("Answered", ["192.168.10.120"])) as check:
        render_network(conf, leases, "192.168.10.0/24", None, "192.168.10.1", hostname="client-a")
        check.assert_called_once_with("client-a", "192.168.10.1")


def test_network_page_escapes_device_names_and_marks_temporary(tmp_path):
    from fwagent.lan_view import render_network
    conf, leases = tmp_path / "conf", tmp_path / "leases"
    conf.touch()
    leases.write_text("9999999999 aa:bb:cc:dd:ee:ff 192.168.10.122 <script>x</script> *\n")
    html = render_network(conf, leases, "192.168.10.0/24", None, "192.168.10.1", now=datetime(2026, 11, 29, 12))
    assert "<script>x" not in html and "Temporary" in html and "Addresses are not handed out" in html


def test_network_addresses_old_and_new(tmp_path):
    get = served(tmp_path)
    try:
        for path in ("/network", "/dhcp", "/lan", "/dns"):
            assert get(path, auth=None)[0] == 401
            status, _, body = get(path)
            assert status == 200 and "Local names" in body and "Devices" in body
            assert "The devices on the LAN, the addresses they are given" in body
        assert get("/network/lookup/bad_name!")[0] == 404
        assert get("/dns/lookup/" + "a" * 300)[0] == 404
    finally:
        get.server.shutdown(); get.server.server_close()


def test_activity_tabs_and_old_addresses(tmp_path):
    get = served(tmp_path)
    try:
        for paths, text in ((("/activity", "/blocked"), "Blocked, last 24 hours"),
                            (("/activity/changes", "/history"), "Change history"),
                            (("/activity/dns", "/dns/queries"), "Up to 100 queries from the last 15 minutes.")):
            for path in paths:
                assert get(path, auth=None)[0] == 401
                status, _, body = get(path)
                assert status == 200 and text in body
                assert 'href="/activity/changes"' in body and 'href="/activity/dns"' in body
        assert get("/activity/dns/192.168.10.5")[0] == 200
        assert get("/lan/192.168.10.5")[0] == 200
        for bad in ("/activity/dns/zz", "/lan/999.1.1.1", "/activity/nope", "/activity/dns/1.2.3.4/reverse/x"):
            assert get(bad)[0] == 404
    finally:
        get.server.shutdown(); get.server.server_close()


def test_changes_tab_escapes_history(tmp_path):
    from fwagent.web import render_activity_changes
    html = render_activity_changes([dict(id="a", time="x", command="<script>c</script>", summary="s",
                                         diff=["<b>d</b>"], status="confirmed", via="<i>v</i>")])
    assert "<script>c" not in html and "<b>d" not in html and "<i>v" not in html and "unknown time" in html


from fwagent.web import render_settings


def view(**over):
    base = dict(admin=dict(wan_if="eth0", lan_if="eth1", lan_address="192.168.10.1/24", admin_tcp_ports=[22],
                           web_port=8080, wan_sources_plain="", wan_status_page=False),
                admin_in_force=True, admin_why_not=None, admin_differs=False,
                dhcp_range=("192.168.10.100", "192.168.10.200"), upstream_dns=["1.1.1.1"], devices=[],
                allow_quic=False, log_blocked=True, chat_can_apply=False, rollback_seconds=60, built_matches=True)
    return dict(base, **over)


def test_settings_page_groups_and_values():
    html = render_settings(view())
    order = [html.index(h) for h in ("Network ports", "Addresses and names", "Admin access", "Behaviour")]
    assert order == sorted(order)
    for text in ("192.168.10.100 to 192.168.10.200", "60 seconds", "SSH on port 22", "port 8080",
                 "None named, so rules apply to all devices", "Matches the rules that are running.",
                 "In force since the last fw-agent init.", "A chat session that is already open keeps the tools it started with."):
        assert text in html


def test_settings_page_says_when_values_are_not_in_force():
    assert "config.yaml has been edited" in render_settings(view(built_matches=False))
    assert "Could not compare" in render_settings(view(built_matches=None))
    assert "different admin settings" in render_settings(view(admin_differs=True))
    off = render_settings(view(admin_in_force=False, admin_why_not="off", built_matches=None))
    assert "Not in force: the firewall is off." in off and "In force since" not in off
    assert "Could not compare" not in off
    assert "no record" in render_settings(view(admin_in_force=False, admin_why_not="no_record"))
    assert "In force since" not in render_settings(view(admin_in_force=False, admin_why_not="no_record"))


def test_settings_page_wan_and_devices():
    html = render_settings(view(admin=dict(view()["admin"], wan_sources_plain="any", wan_status_page=True),
                                devices=[dict(name="tv", mac="aa:bb:cc:dd:ee:ff", ip="192.168.10.7")],
                                allow_quic=True, chat_can_apply=True, log_blocked=False))
    for text in ("With a key, from any", "tv", "aa:bb:cc:dd:ee:ff", "192.168.10.7", "Allowed"):
        assert text in html


def test_settings_page_escapes_and_hides(tmp_path):
    html = render_settings(view(devices=[dict(name="<script>n</script>", mac="<b>m</b>", ip=None)],
                                upstream_dns=["<i>d</i>"]))
    assert "<script>n" not in html and "<b>m" not in html and "<i>d" not in html
    eng = live_engine(tmp_path)
    eng.config.web_user = "zq-unique-user"
    assert "zq-unique-user" not in render_settings(eng.settings_view())
    get = served(tmp_path, wan=True)
    try:
        assert get("/settings", auth=None)[0] == 401
        status, _, body = get("/settings")
        assert status == 200 and "Admin access" in body
        assert "pbkdf2" not in body and str(get.eng.config.state_dir) not in body and "SHA-256" not in body
    finally:
        get.server.shutdown(); get.server.server_close()


def test_settings_behaviour_notice_sits_between_chat_and_quic():
    notices = {True: "Matches the rules that are running.", False: "config.yaml has been edited",
               None: "Could not compare"}
    for built, text in notices.items():
        html = render_settings(view(built_matches=built))
        card = html[html.index("<h2>Behaviour</h2>"):]
        assert card.index("Chat assistant can apply changes") < card.index(text) < card.index("QUIC (UDP 443)")
        assert "applies from the next change" in card


def test_settings_empty_dns_and_escaped_admin_values():
    assert "None set" in render_settings(view(upstream_dns=[]))
    html = render_settings(view(admin=dict(view()["admin"], wan_sources_plain="<u>src</u>", wan_if="<s>eth</s>")))
    assert "<u>src" not in html and "<s>eth" not in html


def test_every_page_answers_on_both_sides_and_explains_itself(tmp_path):
    intros = {"/firewall": "Everything that is let through.", "/network": "The devices on the LAN",
              "/activity": "What the gateway has blocked", "/settings": "How this gateway is set up.",
              "/raw": "Exactly what is loaded in the running firewall"}
    for wan in (False, True):
        get = served(tmp_path / str(wan), wan=wan)
        try:
            assert get("/")[0] == 200
            for path, text in intros.items():
                assert get(path, auth=None)[0] == 401
                status, _, body = get(path)
                assert status == 200 and text in body, path
        finally:
            get.server.shutdown(); get.server.server_close()


def test_only_get_is_answered_on_new_addresses(tmp_path):
    import http.client
    from test_wan_admin import AUTH
    get = served(tmp_path)
    try:
        for path in ("/firewall", "/network", "/activity", "/activity/changes", "/settings", "/raw"):
            for method in ("POST", "PUT", "DELETE"):
                c = http.client.HTTPConnection("127.0.0.1", get.port, timeout=5)
                c.putrequest(method, path, skip_host=True)
                c.putheader("Host", f"127.0.0.1:{get.port}")
                c.putheader("Authorization", AUTH)
                c.putheader("Content-Length", "0")
                c.endheaders()
                r = c.getresponse()
                assert r.status == 405 and r.getheader("Allow") == "GET", (method, path)
                c.close()
    finally:
        get.server.shutdown(); get.server.server_close()


# ---- final review fixes

from fwagent.web import render_firewall, firewall_admin, render_activity_blocked, render_activity_changes

INIT_ROW = ("A switch-on (fw-agent init) is waiting for confirmation. What this page shows may not match "
            "what is running until it is confirmed or undone.")
INIT_SETTINGS = ("A switch-on (fw-agent init) is waiting for confirmation. These may not match what is "
                 "running until it is confirmed or undone.")
CANNOT_SAY = "Cannot say while a switch-on is waiting for confirmation."
NOT_PROTECTING = ("The firewall is not protecting right now, so this page shows what is set up, not what is "
                  'being enforced. See the <a href="/">Overview</a>.')
SET_UP = "Nothing is set up to be let in."


def write_init_pending(eng, kind, **admin_over):
    """The marker as `Engine.init` writes it (see the marker built in engine.init)."""
    marker = {"at": datetime.now().astimezone().isoformat(), "nonce": "n", "kind": kind,
              "admin": dict(eng._admin_settings(), **admin_over)}
    (eng.store.dir / "init-pending").write_text(json.dumps(marker))


def first_activation_pending(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    write_init_pending(eng, "first")
    return eng


def reload_pending(tmp_path):
    eng = live_engine(tmp_path)
    (eng.store.dir / "init-confirmed").write_text(json.dumps({"admin": eng._admin_settings()}))
    apply_ok(eng, [NTP])
    eng.config.wan_status_page = True                     # config.yaml edited, init re-run
    write_init_pending(eng, "reload")
    return eng


def test_page_state_and_settings_view_see_a_pending_init(tmp_path):
    eng = first_activation_pending(tmp_path / "first")
    assert eng.page_state() == "attention" and eng.settings_view()["init_pending"] is True
    (eng.store.dir / "off-pending").write_text("x")        # a recorded switch-off still wins
    assert eng.page_state() == "off"
    eng = reload_pending(tmp_path / "reload")
    assert eng.page_state() == "attention" and eng.settings_view()["init_pending"] is True
    (eng.store.dir / "init-pending").unlink()
    assert eng.page_state() == "protecting" and eng.settings_view()["init_pending"] is False


def test_overview_with_a_pending_first_activation(tmp_path):
    html = render_overview(first_activation_pending(tmp_path).status())
    assert INIT_ROW in html and "The firewall is off" not in html
    assert html.split('<div class="grow">', 1)[1].startswith(INIT_ROW)   # the first row
    assert NOTHING not in html and CANNOT_SAY in html


def test_overview_with_a_pending_reload(tmp_path):
    html = render_overview(reload_pending(tmp_path).status())
    assert INIT_ROW in html and "different admin settings" not in html
    assert NOTHING not in html and CANNOT_SAY in html
    assert html.split('<div class="grow">', 1)[1].startswith(INIT_ROW)   # the first row


def test_firewall_and_settings_with_a_pending_init(tmp_path):
    # A first switch-on has nothing running to compare with, so all four cards carry the notice.
    for eng, notices in ((first_activation_pending(tmp_path / "f"), 4), (reload_pending(tmp_path / "r"), 2)):
        view = eng.settings_view()
        html = render_firewall(eng.status(), firewall_admin(view), eng.page_state())
        assert NOTHING not in html and CANNOT_SAY in html
        assert "SSH on port" not in html and "status page on port" not in html
        assert "Admin access from the internet side" not in html and ">Off<" not in html
        assert "reached on the gateway itself" not in html
        html = render_settings(view)
        assert html.count(INIT_SETTINGS) == notices and "In force since" not in html
        assert "different admin settings" not in html


def test_a_pending_first_activation_never_reads_as_off(tmp_path):
    eng = first_activation_pending(tmp_path)
    html = render_settings(eng.settings_view())
    assert "the firewall is off" not in html
    behaviour = html.split("<h2>Behaviour</h2>", 1)[1]    # the notice sits only over the rows it describes
    assert (behaviour.index("Unconfirmed changes undo after") < behaviour.index(INIT_SETTINGS)
            < behaviour.index("QUIC"))
    html = render_overview(eng.status())
    assert "Not protecting right now" not in html and "Switch-on waiting for confirmation" in html


def test_a_pending_reload_never_states_the_old_admin_access(tmp_path):
    eng = reload_pending(tmp_path)
    old = dict(eng._admin_settings(), wan_sources=["203.0.113.0/24"], wan_status_page=True)
    (eng.store.dir / "init-confirmed").write_text(json.dumps({"admin": old}))
    st = eng.status()
    assert st["wan_admin"]["ssh_sources"]                  # the record still says the old thing
    for html in (render_overview(st), render_firewall(st, firewall_admin(eng.settings_view()), eng.page_state())):
        assert "203.0.113.0/24" not in html and "This status page" not in html
        assert "Admin access from the WAN side" not in html
        assert CANNOT_SAY in html.split("Let in from the internet", 1)[1]
    assert "entries</span>" not in render_overview(st) and "entry</span>" not in render_overview(st)


def test_a_gateway_that_is_off_still_says_so(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    html = render_settings(eng.settings_view())
    assert html.count("From config.yaml. Not in force: the firewall is off.") == 4 and INIT_SETTINGS not in html
    html = render_overview(eng.status())
    assert "Not protecting right now" in html and "Switch-on waiting for confirmation" not in html
    html = render_firewall(eng.status(), None, "off")
    assert SET_UP in html and NOTHING not in html


def test_settings_page_without_a_pending_init_keeps_its_notices():
    html = render_settings(view(init_pending=False))
    assert "In force since the last fw-agent init." in html and INIT_SETTINGS not in html
    html = render_settings(view(admin_in_force=False, admin_why_not="something-else"))
    assert "From config.yaml. Not in force." in html and "no record" not in html


def test_firewall_page_when_not_protecting(tmp_path):
    for state in ("off", "attention"):
        st = live_engine(tmp_path / state).status()
        html = render_firewall(st, None, state)
        assert NOT_PROTECTING in html and "What is set up to be let through." in html
        assert "Anything not on this page is blocked" not in html
        assert SET_UP in html and NOTHING not in html
        assert html.index(NOT_PROTECTING) < html.index("Allowed out to the internet")
    html = render_firewall(live_engine(tmp_path / "p").status(), None, "protecting")
    assert NOT_PROTECTING not in html and NOTHING in html
    assert "Everything that is let through. Anything not on this page is blocked." in html


def test_served_firewall_page_when_off_or_not_loaded(tmp_path):
    for name, kw, pill in (("off", dict(activated=False), ">Off<"), ("nl", dict(table=False), ">Needs attention<")):
        get = served(tmp_path / name, **kw)
        try:
            status, _, body = get("/firewall")
            assert status == 200 and NOT_PROTECTING in body and pill in body
            assert "Anything not on this page is blocked" not in body
        finally:
            get.server.shutdown(); get.server.server_close()


def test_overview_let_in_when_not_protecting(tmp_path):
    off = render_overview(live_engine(tmp_path / "off", activated=False).status())
    assert SET_UP in off and NOTHING not in off and "The firewall is off" in off
    not_loaded = render_overview(live_engine(tmp_path / "nl").status())
    assert SET_UP in not_loaded and NOTHING not in not_loaded and "not loaded right now" in not_loaded
    eng = live_engine(tmp_path / "u")
    (eng.store.dir / "off-pending").write_text("x")
    html = render_overview(eng.status())
    assert SET_UP in html and NOTHING not in html


def test_built_matches_ignores_admin_only_edits(tmp_path):
    eng = live_engine(tmp_path)
    (eng.store.dir / "init-confirmed").write_text(json.dumps({"admin": eng._admin_settings()}))
    apply_ok(eng, [NTP])
    assert eng.settings_view()["built_matches"] is True
    eng.config.admin_tcp_ports = [2222]
    v = eng.settings_view()
    assert v["built_matches"] is True and v["admin_differs"] is True
    eng.config.log_blocked = not eng.config.log_blocked
    assert eng.settings_view()["built_matches"] is False


def test_changes_tolerate_missing_and_null_fields(tmp_path):
    html = render_activity_changes([dict(id="a", time=None, summary="s")])
    assert "Change history" in html
    st = live_engine(tmp_path).status()
    st["recent_changes"] = [dict(id="a", time=None, summary="<b>s</b>", command=None, status="confirmed",
                                 via=None, approved_by=None)]
    html = render_overview(st)
    assert "&lt;b&gt;s" in html and "None" not in html


def test_old_rule_pages_send_you_to_the_firewall_page(tmp_path):
    get = served(tmp_path)
    try:
        apply_ok(get.eng, [NTP])
        rid = get.eng.policy().rules[0].id
        for path in (f"/rule/{rid}", "/rule/x", "/rule/"):
            status, head, body = get(path)
            assert status == 303 and "\r\nLocation: /firewall\r\n" in head + "\r\n" and body == "", path
            assert get(path, auth=None)[0] == 401          # behind the same login as every page
        assert get(f"/rule/{rid}", host="evil.example")[0] == 421
        status, _, body = get("/firewall")
        assert "Details" not in body and "/rule/" not in body
        assert "Details" not in get("/")[2] and "/rule/" not in get("/")[2]
    finally:
        get.server.shutdown(); get.server.server_close()


def test_blocked_table_escapes():
    html = render_activity_blocked([dict(device="<script>d</script>", destination="<img src=x>", count=3)])
    assert "<script>d" not in html and "<img" not in html and "&lt;img src=x&gt;" in html


def test_dns_lookups_table_escapes(tmp_path):
    from fwagent.lan_view import render_queries
    conf, leases, log = tmp_path / "conf", tmp_path / "leases", tmp_path / "dns.log"
    conf.touch(); leases.touch()
    log.write_text("Nov 29 11:59:59 dnsmasq[1]: query[A] <script>q</script>.example from 192.168.10.5\n")
    html = render_queries(conf, leases, log, "192.168.10.1", now=datetime(2026, 11, 29, 12))
    assert "<script>q" not in html and "&lt;script&gt;q&lt;/script&gt;.example" in html


def test_dead_css_is_gone():
    from fwagent.web import CSS
    assert ".tile" not in CSS and "button{" not in CSS


# ---------------------------------------------------------------- every destination as a pill

from fwagent import web as web_module
from fwagent.services import domain_reason

WINDOWS = ["microsoft.com", "cloudfront.net", "oneget.org", "trafficmanager.net", "blob.core.windows.net",
           "azurefd.net", "powershellgallery.com"]


def pill(d: str, title: str | None = None) -> str:
    t = f' title="{title}"' if title is not None else ""
    return f'<span class="dest"{t}><span class="star">*.</span>{d}</span>'


def allowed_table(html: str) -> str:
    return html.split("<h2>Allowed out to the internet</h2>", 1)[1].split("Let in from the internet", 1)[0]


def test_every_domain_is_a_pill_and_nothing_is_cut_short(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [dict(op="add_rule", rule=dict(id="win", title="Windows", domains=WINDOWS, ports=[443]))])
    html = render_firewall(eng.status())
    table = allowed_table(html)
    for d in WINDOWS:
        assert pill(d) in table, d
    assert " more" not in table and "<th>Used</th>" in table
    assert "<th>Rule</th><th>Who</th><th>Where to</th><th>How</th><th>Used</th></tr>" in table
    assert ">TCP port 443<" in table and ">All devices<" in table
    assert (f'<div class="key">{pill("microsoft.com")} means microsoft.com and everything under it.</div>'
            in table)


def test_address_ranges_are_plain_pills(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [dict(op="add_rule", rule=dict(id="any", title="Anything", cidrs=["0.0.0.0/0"], ports=[8443])),
                   dict(op="add_rule", rule=dict(id="lab", title="Lab", cidrs=["203.0.113.0/24"], ports=[22]))])
    table = allowed_table(render_firewall(eng.status()))
    assert '<span class="dest">any IPv4 address</span>' in table
    assert '<span class="dest">203.0.113.0/24</span>' in table
    assert 'class="star"' not in table and 'class="key"' not in table   # no domains, no key
    assert "learned" not in table


def test_a_service_domain_explains_itself_on_hover(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [dict(op="add_rule", rule=dict(id="youtube", title="YouTube", service="youtube",
                                                 domains=["example.org"]))])
    table = allowed_table(render_firewall(eng.status()))
    from html import escape
    assert pill("youtube.com", escape(domain_reason("youtube.com"))) in table
    assert pill("googlevideo.com", escape(domain_reason("googlevideo.com"))) in table
    assert pill("example.org") in table                     # added by the owner: no tooltip
    assert table.index("youtube.com") < table.index("example.org")   # Rule.all_domains() order
    assert ">TCP ports 443, 80<" in table


def test_used_shows_traffic_then_learned_addresses(tmp_path):
    st = live_engine(tmp_path).status()
    base = dict(enabled=True, devices=[], service=None, cidrs=[], protocol=None, ports=[443],
                created_at="", source="", plain="x: y")
    st["rules"] = [dict(base, id="a", title="A", domains=["a.com"], domain_count=1, learned_ips=5, bytes=2048),
                   dict(base, id="b", title="B", domains=["b.com"], domain_count=1, learned_ips=1, bytes=0),
                   dict(base, id="c", title="C", domains=[], cidrs=["198.51.100.0/24"], domain_count=0,
                        learned_ips=0, bytes=0)]
    table = allowed_table(render_firewall(st))
    assert '2.0 KB<div class="used">5 addresses learned</div>' in table
    assert '0 B<div class="used">1 address learned</div>' in table
    assert table.count("learned") == 2


def test_no_destination_and_paused_rules(tmp_path):
    st = live_engine(tmp_path).status()
    st["rules"] = [dict(enabled=False, devices=["kids-tablet"], service=None, cidrs=[], protocol="udp", ports=[],
                        created_at="", source="", plain="x", id="a", title="A", domains=[], domain_count=0,
                        learned_ips=0, bytes=0)]
    table = allowed_table(render_firewall(st))
    assert '<span class="dest">any address</span>' in table and ">any UDP port<" in table
    assert ">kids-tablet<" in table and "Paused" in table


def test_pills_and_tooltips_are_escaped(tmp_path, monkeypatch):
    evil = '"><img src=x onerror=alert(1)>'
    monkeypatch.setattr(web_module, "domain_reason", lambda d: evil)
    st = live_engine(tmp_path).status()
    st["rules"] = [dict(enabled=True, devices=[evil], service="youtube", cidrs=[evil], protocol=None, ports=[],
                        created_at="", source="", plain="x", id="a", title=evil, domains=[evil, "youtube.com"],
                        domain_count=2, learned_ips=0, bytes=0)]
    html = render_firewall(st) + render_overview(st)
    assert "<img" not in html and 'title=""' not in html
    assert 'title="&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"' in html


def test_no_details_anywhere(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    for html in (render_firewall(eng.status()), render_overview(eng.status())):
        assert "Details" not in html and "/rule/" not in html
    assert not hasattr(web_module, "render_rule")


def test_wan_admin_is_never_listed_as_a_way_in_but_settings_still_shows_it(tmp_path):
    eng = live_engine(tmp_path)
    record = dict(eng._admin_settings(), wan_sources=["198.51.100.0/24"], wan_status_page=True)
    (eng.store.dir / "init-confirmed").write_text(json.dumps({"admin": record}))
    eng.config.wan_sources, eng.config.wan_status_page = ["198.51.100.0/24"], True
    eng.sys.table = True                               # rules loaded: protecting
    st = eng.status()
    assert st["wan_admin"]["ssh_sources"] and st["wan_admin"]["status_page"]
    for html in (render_firewall(st, firewall_admin(eng.settings_view())), render_overview(st)):
        let_in = html.split("Let in from the internet", 1)[1]
        assert "SSH with a key" not in html and "This status page" not in html and "Set by the owner" not in html
        assert "198.51.100.0/24" not in let_in and NOTHING in let_in
    settings = render_settings(eng.settings_view())
    assert "With a key, from 198.51.100.0/24" in settings
    assert "<dt>Status page from the internet side</dt><dd>On</dd>" in settings


LINE = '<div class="sub let-in-line">{}</div>'


def test_let_in_subtext_variants(tmp_path):
    st = live_engine(tmp_path).status()
    forwards = "Port forwards to devices on the LAN."
    for ssh, page_on, extra in (("any address", True, " SSH and this website are reached on the gateway itself."),
                                ("any address", False, " SSH is reached on the gateway itself."),
                                (None, True, " This website is reached on the gateway itself."),
                                (None, False, "")):
        st["wan_admin"] = dict(st.get("wan_admin") or {}, ssh_sources=ssh, status_page=page_on)
        html = render_firewall(st)
        assert LINE.format(forwards + extra) in html, (ssh, page_on)
        st["init_pending"] = True                       # rule 42: nothing about admin access
        html = render_firewall(st)
        assert LINE.format(forwards) in html and "gateway itself" not in html
        st["init_pending"] = False


def test_set_preview_uses_pills_from_typed_rules():
    st = {"rules": [], "port_forwards": [], "wan_admin": {}}
    typed = [dict(id="w", title="Windows", domains=WINDOWS, ports=[443]),
             dict(id="t", title="Time", domains=["pool.ntp.org"], protocol="udp", ports=[123], devices=["pc"]),
             dict(id="y", title="YouTube", service="youtube")]
    switch = {"sets": [{"id": "s", "name": "S", "rules": ["Windows: all devices → microsoft.com and 6 more"],
                        "typed_rules": typed, "set_hash": "h", "token": "t"}],
              "in_force": None, "blocked": None, "base": "b", "expires": 1, "result": None, "error": None}
    html = render_firewall(st, None, "protecting", switch)
    preview = html.split('<div class="rs-set pv" data-set="s" hidden>', 1)[1]
    for d in WINDOWS:
        assert pill(d) in preview, d
    assert " more" not in preview
    assert ">UDP port 123<" in preview and ">pc<" in preview and ">All devices<" in preview
    assert ">TCP ports 443, 80<" in preview and 'title="' in preview
    assert "<th>Rule</th><th>Who</th><th>Where to</th><th>How</th></tr>" in preview


def test_settings_intro_is_neutral():
    html = render_settings(view())
    assert "How this gateway is set up." in html and "AI can" not in html and "nor can this page" not in html


# --- SSH tunnels for colleagues (tunnel account) ---------------------------------------------
from fwagent.cli import wan_admin_lines

TUNNEL_ON = "The account admin can reach any device on the LAN, nothing else"


def tunnel_view(name="admin", **over):
    return view(admin=dict(view()["admin"], tunnel_account=name), **over)


def test_settings_page_shows_tunnels():
    html = render_settings(tunnel_view())
    assert "SSH tunnels for colleagues" in html and TUNNEL_ON in html


def test_settings_page_shows_tunnels_off():
    html = render_settings(view())
    assert "SSH tunnels for colleagues" in html
    assert html.split("SSH tunnels for colleagues</dt><dd>", 1)[1].startswith("Off</dd>")


def test_tunnel_account_name_is_escaped():
    html = render_settings(tunnel_view("<b>x"))
    assert "&lt;b&gt;x" in html and "<b>x" not in html


def test_settings_tunnel_row_while_switch_on_pending(tmp_path):
    eng = reload_pending(tmp_path)
    (eng.store.dir / "init-confirmed").write_text(json.dumps({"admin": dict(eng._admin_settings(), tunnel_account="admin")}))
    html = render_settings(eng.settings_view())
    assert "Cannot say until the switch-on is confirmed" in html and "can reach" not in html


def test_settings_tunnel_row_while_off(tmp_path):
    eng = live_engine(tmp_path, activated=False)
    eng.config.tunnel_account = "admin"                    # config.yaml names an account
    html = render_settings(eng.settings_view())
    assert html.split("SSH tunnels for colleagues</dt><dd>", 1)[1].startswith("Off</dd>")
    assert "can reach" not in html


def tunnel_status(eng, problem="the account changed"):
    st = eng.status()
    st["wan_admin"] = dict(st["wan_admin"], tunnel_account="admin", tunnel_problem=problem)
    return st


def test_page_warns_when_the_account_changed(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    html = render_overview(tunnel_status(eng, "it <i>moved</i>"))
    assert "SSH tunnels need attention." in html and "it &lt;i&gt;moved&lt;/i&gt;" in html
    assert "SSH tunnels need attention" not in render_overview(tunnel_status(eng, None))


def test_tunnel_problem_is_not_stated_while_a_switch_on_is_pending(tmp_path):
    eng = reload_pending(tmp_path)
    st = tunnel_status(eng)
    assert st["init_pending"]
    assert "SSH tunnels need attention" not in render_overview(st)
    assert not any("SSH tunnels" in l for l in wan_admin_lines(st["wan_admin"], True))
    assert any("SSH tunnels" in l for l in wan_admin_lines(st["wan_admin"], False))


def test_firewall_page_and_overview_do_not_mention_tunnels(tmp_path):
    eng = live_engine(tmp_path)
    apply_ok(eng, [NTP])
    st = eng.status()
    st["wan_admin"] = dict(st["wan_admin"], tunnel_account="admin")
    for html in (render_overview(st), render_firewall(st, firewall_admin(eng.settings_view()), eng.page_state())):
        assert "tunnel" not in html.lower()


def test_status_lines_show_tunnels_and_problem():
    lines = wan_admin_lines({"tunnel_account": "admin", "tunnel_problem": "x"})
    assert "SSH tunnels: the account admin can reach any device on the LAN, nothing else\n" in lines
    assert "!! SSH tunnels: x\n" in lines
    assert wan_admin_lines({"tunnel_account": None, "tunnel_problem": None}) == []


def test_readme_tunnel_block_closes_socket_forwarding():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "README.md").read_text()
    for line in ("AllowStreamLocalForwarding no", "PermitOpen any", "PermitUserRC no", "AllowTcpForwarding local"):
        assert line in text
