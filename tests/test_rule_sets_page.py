"""Switching rule sets from the status page's Firewall page (Task 5)."""
from __future__ import annotations

import base64
import http.client
import json
import re
import socket
import threading
import time
from html.parser import HTMLParser
from urllib.parse import urlencode

import pytest
import yaml

from fwagent import rulesets, web
from fwagent.config import parse_config
from fwagent.engine import Engine
from fwagent.policy import Store
from fwagent.web import hash_password, make_server, render_firewall

from test_review_fixes import LiveFakeSystem
from test_rule_sets import CID, IOT, PS, TIME, WIN, loaded, policy_with, raw, saved

AUTH = "Basic " + base64.b64encode(b"admin:pw").decode()
PW_HASH = hash_password("pw")


class Forms(HTMLParser):
    """Every <form>'s hidden inputs, by the set it is for."""

    def __init__(self):
        super().__init__()
        self.forms: dict[str, dict[str, str]] = {}
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {"_action": a.get("action"), "_method": a.get("method")}
        elif tag == "input" and self._cur is not None:
            self._cur[a["name"]] = a["value"]

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms[self._cur["set"]] = self._cur
            self._cur = None



FLASH_LINE = '<div class="rs-line rs-flash" id="rs-now">{}</div>'

def forms(body):
    p = Forms()
    p.feed(body)
    return p.forms


class Served:
    """A switched-on gateway with a config.yaml behind it and its status page on one listener."""

    def __init__(self, tmp_path, wan=False, switching=True):
        with socket.socket() as so:
            so.bind(("127.0.0.1", 0))
            self.port = so.getsockname()[1]
        self.body = {**raw(tmp_path), "status_page_can_switch_sets": switching,
                     "admin": {"web_port": self.port, "web_password_hash": PW_HASH, "wan_status_page": True}}
        self.cfg_file = tmp_path / "config.yaml"
        self.cfg_file.write_text(yaml.safe_dump(self.body))
        cfg = parse_config(self.body)
        eng = Engine(cfg, Store(cfg.state_dir), LiveFakeSystem(), config_path=self.cfg_file)
        eng._start_watchdog = lambda change_id, nonce="": None
        (eng.store.dir / "init-confirmed").write_text(json.dumps({"admin": eng._admin_settings()}))
        loaded(eng)
        self.eng = eng
        self.connect = "127.0.0.2" if wan else "127.0.0.1"
        self.server = make_server(eng, self.connect, self.port, wan=wan)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.own = f"http://{self.connect}:{self.port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def setting(self, on: bool):
        self.cfg_file.write_text(yaml.safe_dump({**self.body, "status_page_can_switch_sets": on}))

    def request(self, method, path, headers=None, body=b""):
        c = http.client.HTTPConnection(self.connect, self.port, timeout=10)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        hdrs = {"Host": f"{self.connect}:{self.port}", "Authorization": AUTH, **(headers or {})}
        for k, v in hdrs.items():
            for one in (v if isinstance(v, list) else [v]):
                if one is not None:
                    c.putheader(k, one)
        if "Content-Length" not in hdrs:
            c.putheader("Content-Length", str(len(body)))
        c.endheaders()
        if body:
            c.send(body)
        r = c.getresponse()
        out = r.status, r.read().decode(), r
        c.close()
        return out

    def get(self, path="/firewall", **kw):
        return self.request("GET", path, **kw)

    def post(self, fields, origin="own", referer=None, ctype="application/x-www-form-urlencoded",
             path="/firewall/rule-set", auth=AUTH, raw_body=None, extra=None):
        headers = {"Content-Type": ctype, "Authorization": auth}
        if origin is not None:
            headers["Origin"] = self.own if origin == "own" else origin
        if referer is not None:
            headers["Referer"] = referer
        headers.update(extra or {})
        body = raw_body if raw_body is not None else (urlencode(fields).encode() if isinstance(fields, dict)
                                                      else urlencode(fields).encode())
        return self.request("POST", path, headers=headers, body=body)

    def form_for(self, set_id):
        status, body, _ = self.get()
        assert status == 200, body
        f = forms(body)[set_id]
        return {k: v for k, v in f.items() if not k.startswith("_")}


@pytest.fixture
def srv(tmp_path):
    s = Served(tmp_path)
    yield s
    s.close()


def rule_ids(eng):
    return sorted(r.id for r in eng.policy().rules)


def history_len(eng):
    return len(eng.store.history())


# ---------------------------------------------------------------- the card

def test_card_is_unchanged_when_the_setting_is_off(tmp_path):
    s = Served(tmp_path, switching=False)
    try:
        saved(s.eng, "alpha", "Alpha", [CID])
        status, body, r = s.get()
        assert status == 200
        for word in ("<form", "<select", "<template", "Rule set", "needs this page", "rs-set"):
            assert word not in body, word
        assert "View only" not in body and "except rule sets" not in body
        st = s.eng.status()
        assert render_firewall(st, None, "protecting") == render_firewall(st, None, "protecting", None)
    finally:
        s.close()


def test_header_says_nothing_about_view_only_when_on(srv):
    status, body, r = srv.get("/")
    assert status == 200 and "View only" not in body and "except rule sets" not in body
    assert "form-action 'self'" in r.getheader("Content-Security-Policy")


def test_dropdown_lists_no_rules_first_and_marks_the_set_in_force(srv):
    saved(srv.eng, "b-set", "Beta", [CID, IOT])
    saved(srv.eng, "a-set", "Alpha", [WIN])
    srv.eng.store.save_policy(policy_with([{**CID}, {**IOT}]))
    status, body, _ = srv.get()
    assert status == 200
    options = re.findall(r'<option value="([^"]*)"( selected)?>([^<]*)</option>', body)
    assert [(v, n) for v, _, n in options] == [("no-rules", "No rules (block everything)"),
                                              ("a-set", "Alpha"), ("b-set", "Beta")]
    assert [v for v, sel, _ in options if sel] == ["b-set"]
    assert "Unsaved changes" not in body
    assert "Beta is in force." in body and "Beta stays in force until you apply." in body
    assert "Switching rule sets needs this page&#x27;s script." in body
    # one hidden table per set, each with its own rules; the live table stays as it is
    assert re.search(r'<div class="rs-set pv" data-set="a-set" hidden>.*?Windows Update', body, re.S)
    assert '<div id="rs-live">' in body
    # the dropdown and Apply exist only inside the template the page's script clones
    tpl = body.split('<template id="rs-tpl">', 1)[1].split("</template>", 1)[0]
    assert "<select" in tpl and 'id="rs-go"' in tpl
    outside = body.replace(tpl, "")
    assert "<select" not in outside and "<button" not in outside.split("<template", 1)[0]


def test_unsaved_changes_shown_when_no_set_matches(srv):
    saved(srv.eng, "a-set", "Alpha", [WIN])
    srv.eng.store.save_policy(policy_with([{**PS}]))
    status, body, _ = srv.get()
    assert '<option value="" selected>Unsaved changes</option>' in body
    assert "Unsaved changes are in force." in body and "Unsaved changes stay in force until you apply." in body


def test_script_is_the_pages_own_and_has_no_inline_handlers(srv):
    saved(srv.eng, "a-set", "Alpha", [WIN])
    status, body, r = srv.get()
    nonce = re.search(r"script-src 'nonce-([^']+)'", r.getheader("Content-Security-Policy")).group(1)
    scripts = re.findall(r"<script([^>]*)>(.*?)</script>", body, re.S)
    assert scripts and all(f'nonce="{nonce}"' in attrs for attrs, _ in scripts)
    assert not re.search(r"\son[a-z]+=", body)
    assert all("innerHTML" not in code for _, code in scripts)


# ---------------------------------------------------------------- the POST

def test_post_switches_and_the_page_says_so(srv):
    saved(srv.eng, "fr-1-4", "FR 1.4 Hub Rules", [CID, WIN, PS, TIME])
    fields = srv.form_for("fr-1-4")
    assert set(fields) == {"set", "base", "expires", "set_hash", "token"}
    status, body, r = srv.post(fields)
    assert status == 303, body
    last = srv.eng.store.history()[-1]
    assert r.getheader("Location") == f"/firewall?switched={last['id']}"
    assert rule_ids(srv.eng) == sorted(["cid-services", "windows-update", "powershell", "time-sync"])
    assert last["status"] == "confirmed" and last["approved_by"] == "status page from 127.0.0.1"
    status, body, _ = srv.get(r.getheader("Location"))
    # one status line, highlighted briefly; no separate "is active" banner
    assert status == 200 and FLASH_LINE.format("FR 1.4 Hub Rules is in force.") in body
    assert " is active." not in body
    # the Activity page says who switched it
    status, body, _ = srv.get("/activity/changes")
    assert "Switched to FR 1.4 Hub Rules" in body and "status page from 127.0.0.1" in body


def test_switched_message_only_for_a_confirmed_switch(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    save_id = srv.eng.store.history()[-1]["id"]
    for q in (save_id, "0123456789ab", "<b>x</b>", ""):
        status, body, _ = srv.get(f"/firewall?switched={q}")
        assert status == 200 and "rs-line rs-flash" not in body


def test_post_refused_without_origin_or_with_a_foreign_origin(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    fields = srv.form_for("a-set")
    before = history_len(srv.eng)
    for kw in ({"origin": None}, {"origin": "http://evil.example"}, {"origin": "null"},
               {"origin": f"https://{srv.connect}:{srv.port}"},
               {"origin": None, "referer": "http://evil.example/firewall"},
               {"origin": None, "referer": srv.own},                               # not followed by "/"
               {"origin": None, "referer": srv.own + ".evil.example/"},
               {"origin": "http://evil.example", "referer": srv.own + "/firewall"}):
        status, body, _ = srv.post(fields, **kw)
        assert status == 403 and "This request did not come from this page." in body, kw
    assert srv.eng.policy().rules == [] and history_len(srv.eng) == before
    status, _, _ = srv.post(fields, origin=None, referer=srv.own + "/firewall")    # a Referer is enough
    assert status == 303 and rule_ids(srv.eng) == ["cid-services"]


def test_post_refused_with_a_bad_or_expired_token(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    saved(srv.eng, "b-set", "Beta", [IOT])
    a, b = srv.form_for("a-set"), srv.form_for("b-set")
    secret = srv.server.form_secret
    past = str(int(time.time()) - 1)
    bad = [
        {**a, "token": "0" * 64},
        {**a, "token": a["token"][:-1]},
        {**a, "set": "b-set"},                                   # one set's token for another set
        {**a, "set_hash": b["set_hash"]},
        {**a, "base": "0" * 16},
        {**a, "expires": str(int(a["expires"]) + 60)},
        {**a, "expires": past, "token": web.page_token(secret, a["base"], a["set_hash"], "a-set", past)},
        {**a, "set": "A-SET"},
    ]
    for fields in bad:
        status, body, _ = srv.post(fields)
        assert status == 403 and "This page is out of date. Reload it and try again." in body, fields
    assert srv.eng.policy().rules == [] and [e.get("kind") for e in srv.eng.store.history()] == ["save_set"] * 2


def test_post_refused_when_setting_off(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    fields = srv.form_for("a-set")
    srv.setting(False)                                           # turned off after the page was shown
    before = history_len(srv.eng)
    status, body, _ = srv.post(fields)
    assert status == 403 and "turned off" in body
    assert srv.eng.policy().rules == [] and history_len(srv.eng) == before
    status, body, _ = srv.get()
    assert "<form" not in body and "<select" not in body


def test_post_refused_without_the_password(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    fields = srv.form_for("a-set")
    for auth in (None, "Basic " + base64.b64encode(b"admin:wrong").decode()):
        status, _, _ = srv.post(fields, auth=auth)
        assert status == 401
    assert srv.eng.policy().rules == []


def test_post_to_any_other_path_is_405(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    fields = srv.form_for("a-set")
    for path in ("/", "/firewall", "/firewall/rule-set/", "/firewall/rule-set?x=1", "/firewall/rule-set/a-set",
                 "/approve/x"):
        status, body, r = srv.post(fields, path=path)
        assert status == 405 and r.getheader("Allow") == "GET" and "view-only" in body, path
    for method in ("PUT", "DELETE", "PATCH"):
        status, _, _ = srv.request(method, "/firewall/rule-set")
        assert status == 405, method
    assert srv.eng.policy().rules == []


def test_post_body_must_be_a_small_plain_form(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    fields = srv.form_for("a-set")
    good = urlencode(fields)
    cases = [
        ({"raw_body": (good + "&set=a-set").encode()}, 400),                 # a repeated field
        ({"raw_body": (good + "&extra=1").encode()}, 400),                   # an unknown field
        ({"raw_body": urlencode({k: v for k, v in fields.items() if k != "token"}).encode()}, 400),
        ({"raw_body": (good + "&pad=" + "x" * 2100).encode()}, 413),
        ({"ctype": "application/json"}, 415),
        ({"ctype": "multipart/form-data; boundary=x"}, 415),
        ({"raw_body": b"\xff\xfe" + good.encode()}, 400),
    ]
    for kw, code in cases:
        status, body, _ = srv.post(fields, **kw)
        assert status == code, (kw, status, body)
    status, _, _ = srv.post(fields, extra={"Content-Length": "abc"})
    assert status == 400
    assert srv.eng.policy().rules == [] and history_len(srv.eng) == 1


def test_set_names_and_titles_are_escaped(srv):
    name, title = "Tom & Jerry's set", "Mom & Dad's rule"
    saved(srv.eng, "tj", name, [{**CID, "title": title}])
    status, body, _ = srv.get()
    e_name, e_title = "Tom &amp; Jerry&#x27;s set", "Mom &amp; Dad&#x27;s rule"
    assert f'<option value="tj">{e_name}</option>' in body
    assert re.search(rf'data-set="tj" hidden>.*?{re.escape(e_title)}', body, re.S)
    assert f"Make <b>{e_name}</b> active on" in body and f"Apply {e_name}</button>" in body
    assert "Jerry's" not in body and "Dad's" not in body and "Tom & " not in body


def test_render_firewall_escapes_whatever_it_is_given():
    st = {"rules": [], "port_forwards": [], "wan_admin": {}}
    evil = '</script><b>x"\''
    switch = {"sets": [{"id": "x", "name": evil, "rules": [f"{evil}: all devices → {evil} on TCP port 443"],
                        "typed_rules": [dict(id=evil, title=evil, domains=[evil], cidrs=[evil], devices=[evil],
                                             protocol=evil, ports=[evil])],
                        "set_hash": evil, "token": evil}],
              "in_force": None, "blocked": None, "base": evil, "expires": 1, "result": evil, "error": evil}
    html = render_firewall(st, None, "protecting", switch)
    assert "</script><b>" not in html and "<b>x" not in html
    html = render_firewall(st, None, "protecting", {**switch, "blocked": evil})
    assert "</script><b>" not in html


def test_blocked_reason_replaces_the_form(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    change = srv.eng.apply(srv.eng.propose([{"op": "add_rule", "rule": IOT}], "iot")["id"], approved_by="t")
    status, body, _ = srv.get()
    assert f"Change {change['id']} is waiting for confirmation." in body
    for word in ("<form", "<select", "<template", "is in force.", "needs this page"):
        assert word not in body, word


def test_no_in_force_line_while_not_protecting(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    srv.eng.sys.table = False
    status, body, _ = srv.get()
    assert "is in force." not in body and "<form" not in body
    assert "The firewall is not protecting right now." in body
    srv.eng.sys.table = True
    (srv.eng.store.dir / "init-pending").write_text(json.dumps({"nonce": "n", "kind": "reload",
                                                                 "admin": srv.eng._admin_settings()}))
    status, body, _ = srv.get()
    assert "is in force." not in body and "<form" not in body and "A switch-on is waiting for confirmation." in body


def test_works_on_the_wan_listener_too(tmp_path):
    s = Served(tmp_path, wan=True)
    try:
        saved(s.eng, "a-set", "Alpha", [CID])
        status, body, r = s.post(s.form_for("a-set"))
        assert status == 303 and rule_ids(s.eng) == ["cid-services"]
        assert s.eng.store.history()[-1]["approved_by"] == "status page from 127.0.0.1"
    finally:
        s.close()


# ---------------------------------------------------------------- after a failure

STILL = "The previous rules are still in force."


def test_refused_before_going_live_says_the_previous_rules_are_in_force(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    fields = srv.form_for("a-set")
    srv.eng.store.save_policy(policy_with([{**IOT}]))            # someone changed the rules meanwhile
    status, body, _ = srv.post(fields)
    assert status == 409 and "The rules changed since you opened this page" in body and STILL in body
    assert rule_ids(srv.eng) == ["aws-iot"]


def test_failed_keep_check_says_the_previous_rules_are_in_force(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    fields = srv.form_for("a-set")
    srv.eng.sys.dnsmasq_state = "failed"
    status, body, _ = srv.post(fields)
    assert status == 409 and "previous rules were put back" in body and STILL in body
    assert srv.eng.store.history()[-1]["status"] == "failed" and srv.eng.policy().rules == []
    assert "Traceback" not in body


def test_failed_restore_says_repair_is_needed(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    fields = srv.form_for("a-set")
    srv.eng.sys.dnsmasq_state = "failed"
    eng = srv.server.engine
    real_restore = eng._restore_locked
    eng._restore_locked = lambda change_id, live: (real_restore(change_id, live), "simulated restore failure")[1]
    status, body, _ = srv.post(fields)
    assert status == 409 and srv.eng.store.history()[-1]["status"] == "needs_repair"
    assert STILL not in body
    assert "Putting the previous rules back also failed. Run fw-agent repair on the gateway." in body


# ---------------------------------------------------------------- final review fixes

def test_a_set_that_must_be_saved_again_is_marked_and_offers_no_apply(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    saved(srv.eng, "b-set", "Beta", [TIME])
    old_fields = srv.form_for("a-set")
    srv.body["allow_quic"] = True                     # config edited: CID's TCP 443 now adds UDP 443
    srv.setting(True)
    status, body, _ = srv.get()
    assert status == 200
    options = re.findall(r'<option value="([^"]*)"( selected)?>([^<]*)</option>', body)
    assert ("a-set", "Alpha (save again first)") in [(v, n) for v, _, n in options]
    assert ("b-set", "Beta") in [(v, n) for v, _, n in options]      # UDP 123: allow_quic adds nothing
    f = forms(body)
    assert "a-set" not in f and "b-set" in f
    assert re.search(r'data-set="a-set" hidden>.*?Gateway settings have changed since this set was saved',
                     body, re.S)
    status, body, _ = srv.post(old_fields)            # the engine's own check still refuses it
    assert status in (403, 409) and srv.eng.policy().rules == []


def test_the_switched_message_names_the_set(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    status, _, r = srv.post(srv.form_for("a-set"))
    assert status == 303
    last = srv.eng.store.history()[-1]
    assert last["kind"] == "switch" and last["set_name"] == "Alpha"
    srv.eng.store.update_history(last["id"], summary="something else")
    status, body, _ = srv.get(r.getheader("Location"))
    assert FLASH_LINE.format("Alpha is in force.") in body


def test_confirming_replaces_the_question_with_a_working_line(srv):
    saved(srv.eng, "a-set", "Alpha", [CID])
    status, body, _ = srv.get("/firewall")
    # each set's question carries its own "Switching to" line, shown by the script on submit
    assert '<div class="rs-working" hidden>Switching to <b>Alpha</b>' in body
    assert "this takes a few seconds." in body


def test_refusals_say_rule_sets_can_be_switched_and_pages_do_not(srv, monkeypatch):
    status, body, _ = srv.post({}, path="/")
    assert status == 405 and "view-only" in body and "rule set" in body
    status, body, _ = srv.get("/nowhere")
    assert status == 404 and "View only" not in body and ">Protecting<" not in body

    def broken():
        raise web.EngineError("state unreadable")
    monkeypatch.setattr(srv.server.engine, "status", broken)
    status, body, _ = srv.get("/")
    assert status == 409 and "View only" not in body and "state unreadable" in body


def test_refusals_say_view_only_when_switching_is_off(tmp_path):
    s = Served(tmp_path, switching=False)
    try:
        status, body, _ = s.post({}, path="/")
        assert status == 405 and "view-only" in body and "rule set" not in body
        status, body, _ = s.get("/nowhere")
        assert status == 404 and "View only" not in body
    finally:
        s.close()
