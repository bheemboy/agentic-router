"""The status page. Shows what the firewall enforces, in plain English.

It is view-only, with one exception: while the admin sets status_page_can_switch_sets, the Firewall
page can switch the allow rules to a saved rule set, through exactly one POST address guarded by the
password, a page token and an origin check. Everything else answers GET only. Other changes are made by an agent in chat or with the CLI. It listens on the LAN port, and on
the WAN port too when the admin sets admin.wan_status_page (each listener is tied to its own network
port).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import socket
import ssl
import threading
import time
from datetime import datetime
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, urlparse

from . import rulesets
from .engine import NEEDS_REPAIR, Engine, EngineError
from .lan_view import render_network, render_queries
from .policy import PolicyError
from .services import domain_reason

ITERATIONS = 200_000


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, ITERATIONS)
    return f"pbkdf2_sha256${ITERATIONS}${salt.hex()}${h.hex()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        algo, iters, salt, h = stored.split("$")
        assert algo == "pbkdf2_sha256"
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(calc.hex(), h)
    except Exception:
        return False


CSS = """
*{box-sizing:border-box}body{margin:0;background:#F4F5F7;color:#111827;font:14px/1.5 Inter,system-ui,-apple-system,"Segoe UI",sans-serif}
a{color:#0F766E;text-decoration:none}a:hover{text-decoration:underline}
.mono{font-family:ui-monospace,"JetBrains Mono",Menlo,monospace}
header{display:flex;flex-wrap:wrap;align-items:center;gap:16px;padding:14px 28px;background:#fff;border-bottom:1px solid #E5E7EB}
.brand{font-weight:600;font-size:16px}.host{font-size:12px;color:#4B5563;background:#F3F4F6;padding:2px 8px;border-radius:6px}
.pill{font-size:12px;font-weight:500;padding:3px 10px;border-radius:999px;white-space:nowrap}
.ok{color:#0F5F58;background:#E6F4F1}.no{color:#9A3412;background:#FFEDD5}.warn{color:#854D0E;background:#FEF9C3}.muted-pill{color:#374151;background:#F3F4F6}
.wrap{display:flex;flex-wrap:wrap;gap:24px;padding:24px 28px;max-width:1400px;margin:0 auto}
nav{flex:1 1 180px;max-width:220px;display:flex;flex-direction:column;gap:4px}
nav a{padding:10px 12px;border-radius:8px;color:#374151}nav a.on{background:#E6F4F1;color:#0F5F58;font-weight:500}
nav a small{display:block;font-size:12px;color:#6B7280;font-weight:400}
.intro{margin:0}.intro h1{margin:0;font-size:22px;font-weight:600}.intro p{margin:2px 0 0;color:#4B5563}
.group{font-size:12px;font-weight:600;letter-spacing:.04em;color:#4B5563;text-transform:uppercase;padding:14px 0 8px;border-top:1px solid #F0F1F3;display:flex;justify-content:space-between}
.group:first-of-type{border-top:0}.group span{font-weight:400;text-transform:none;letter-spacing:0}
.tabs{display:flex;gap:20px;border-bottom:1px solid #D1D5DB}.tabs a{padding:8px 0}.tabs [aria-current]{border-bottom:3px solid #0F766E;font-weight:600}
dl{display:grid;grid-template-columns:minmax(140px,220px) 1fr;margin:0}dt,dd{margin:0;padding:10px 12px 10px 0;border-top:1px solid #F0F1F3}dt{color:#4B5563}
main{flex:999 1 560px;min-width:0;display:flex;flex-direction:column;gap:20px}
.card{background:#fff;border:1px solid #E5E7EB;border-radius:12px;padding:6px 20px 12px}
.card h2{margin:0;font-size:16px;font-weight:600}.head{display:flex;align-items:center;justify-content:space-between;padding:12px 0}
.row{display:flex;align-items:center;gap:14px;padding:12px 0;border-top:1px solid #F0F1F3}
.grow{flex:1;min-width:0}.sub{font-size:13px;color:#4B5563}
.cols{display:flex;flex-wrap:wrap;gap:20px;align-items:flex-start}.c3{flex:3 1 420px;min-width:0}.c2{flex:2 1 300px;min-width:0;display:flex;flex-direction:column;gap:20px}
.note{margin-top:6px;padding:12px 14px;border-radius:10px;background:#F9FAFB;font-size:13px;color:#374151}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;font-weight:500;color:#4B5563}
td,th{padding:9px 12px 9px 0;border-top:1px solid #F0F1F3}
pre{margin:0;padding:12px;border-radius:8px;background:#111827;color:#E5E7EB;font-size:12px;overflow-x:auto}
.banner{padding:12px 16px;border-radius:10px;background:#FEF9C3;color:#854D0E}
[hidden]{display:none!important}
.rs-head{flex-wrap:wrap;gap:12px}.rs-controls{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.rs-controls select{min-width:220px}
button,select{font:inherit;padding:4px 10px;border:1px solid #D1D5DB;border-radius:8px;background:#fff;color:#111827;cursor:pointer}
button:hover,select:hover{background:#F3F4F6;border-color:#9CA3AF}button:active{background:#E5E7EB}
button:focus-visible,select:focus-visible{outline:2px solid #0F766E;outline-offset:1px}
button:disabled{cursor:wait;opacity:.6}
.rs-ask button[type=submit]{background:#0F766E;border-color:#0F766E;color:#fff}
.rs-ask button[type=submit]:hover{background:#115E59}
.rs-line{font-size:12px;color:#4B5563;margin:0 0 4px -8px;padding:2px 8px;border-radius:6px;width:fit-content;transition:background-color 1.2s ease,color 1.2s ease}.rs-flash{background:#E6F4F1;color:#0F5F58;font-weight:600;transition:none}.rs-working{display:flex;align-items:center;gap:8px;color:#4B5563}.rs-spin{width:14px;height:14px;border:2px solid #D1D5DB;border-top-color:#0F766E;border-radius:50%;animation:rs-spin .8s linear infinite}@keyframes rs-spin{to{transform:rotate(360deg)}}.pv td{font-weight:600}
.rs-ask{margin:8px 0}.rs-ask .note{margin:0}.rs-buttons{margin-top:8px;display:flex;gap:8px}
.done{margin:8px 0;padding:10px 14px;border-radius:10px;color:#0F5F58;background:#E6F4F1}
"""

SHIELD = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#0F766E" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>'


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _when(iso: str | None) -> str:
    """Format a stored timestamp. Never returns the stored text itself (it is untrusted)."""
    if not iso:
        return ""
    try:
        dt = datetime.fromisoformat(str(iso)).astimezone()
        return escape(dt.strftime("%d %b %H:%M"))
    except (ValueError, TypeError, OverflowError):
        return "unknown time"


MENU = (
    ("overview", "/", "Overview", "Is it working?"),
    ("firewall", "/firewall", "Firewall", "What is open"),
    ("network", "/network", "Network", "Devices and names"),
    ("activity", "/activity", "Activity", "What happened"),
    ("settings", "/settings", "Settings", "How it is set up"),
    ("raw", "/raw", "Raw rules", "For the curious"),
)
PILLS = {"protecting": ("ok", "Protecting"), "off": ("no", "Off"), "attention": ("warn", "Needs attention")}


def intro(heading: str, sentence: str) -> str:
    return f'<div class="intro"><h1>{escape(heading)}</h1><p>{escape(sentence)}</p></div>'


ACTIVITY_INTRO = intro("Activity", "What the gateway has blocked, what was changed, and what devices have been looking up.")


def activity_tabs(active: str) -> str:
    links = "".join(
        f'<a href="{url}"' + (' aria-current="page"' if key == active else "") + f'>{label}</a>'
        for key, url, label in (("blocked", "/activity", "Blocked"), ("changes", "/activity/changes", "Changes"),
                                ("dns", "/activity/dns", "DNS lookups")))
    return f'<div class="tabs" aria-label="Activity views">{links}</div>'


def render_activity_blocked(blocks: list[dict]) -> str:
    rows = "".join(f'<tr><td>{escape(b["device"])}</td><td class="mono">{escape(b["destination"])}</td><td>{b["count"]}</td></tr>' for b in blocks)
    return f'<section class="card"><div class="head"><h2>Blocked, last 24 hours</h2></div><table><tr><th>Device</th><th>Tried to reach</th><th>Times</th></tr>{rows}</table></section>'


def render_activity_changes(history: list[dict]) -> str:
    rows = ""
    for e in history:
        diff = "<br>".join(escape(str(d)) for d in e.get("diff", []))
        # A rule-set switch from the status page says where it came from ("status page from <address>").
        via = (e.get("approved_by") if e.get("applied_origin") == "page" else None) or e.get("via") or ""
        rows += (f'<tr><td>{_when(e.get("time"))}</td><td>"{escape(str(e.get("command") or e.get("summary", "")))}"'
                 f'<div class="sub" style="white-space:pre-wrap">{diff}</div></td>'
                 f'<td>{escape(str(e.get("status") or "").replace("_", " "))}</td><td>{escape(str(via))}</td></tr>')
    return f'<section class="card"><div class="head"><h2>Change history</h2></div><table><tr><th>When</th><th>Change</th><th>Status</th><th>Via</th></tr>{rows}</table></section>'


def page(title: str, active: str, body: str, refresh: bool = False, script: str = "", state: str | None = None,
         switching: bool = False) -> str:
    """`script` is trusted code written in this file only; it runs under a per-response nonce.
    `switching` says the Firewall page may switch rule sets (status_page_can_switch_sets)."""
    nav = "".join(
        f'<a href="{href}" class="{"on" if key == active else ""}">{label}<small>{hint}</small></a>'
        for key, href, label, hint in MENU
    )
    meta = '<meta http-equiv="refresh" content="30">' if refresh else ""
    host = escape(os.uname().nodename)
    js = f'<script nonce="{NONCE_MARK}">{script}</script>' if script else ""
    cls, text = PILLS.get(state, ("", ""))
    pill = f'<span class="pill {cls}">{text}</span>' if text else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
{meta}<title>{escape(title)} · Agentic Router · {host}</title><style>{CSS}</style></head><body>
<header>{SHIELD}<span class="brand">Agentic Router</span><span class="host mono">{host}</span><span style="flex:1"></span>{pill}<span class="sub">{"View only, except rule sets" if switching else "View only"}</span></header>
<div class="wrap"><nav aria-label="Sections">{nav}
</nav>
<main>{body}</main></div>{js}</body></html>"""


NONCE_MARK = "@@FWAGENT-NONCE@@"
RED = 'style="background:#FEE2E2;color:#991B1B"'
NOTHING_IN = "Nothing. No connection can start from the internet."
NOTHING_SET_UP = "Nothing is set up to be let in."
CANNOT_SAY = "Cannot say while a switch-on is waiting for confirmation."
INIT_WAITING = "A switch-on (fw-agent init) is waiting for confirmation."


def empty_let_in(st: dict, protecting: bool) -> str:
    """What to say when nothing is let in: only a gateway that is protecting can say "nothing"."""
    if st.get("init_pending"):
        text = CANNOT_SAY
    elif protecting:
        text = NOTHING_IN
    else:
        text = NOTHING_SET_UP
    return f'<div class="row sub">{escape(text)}</div>'


def let_in_rows(st: dict) -> list[tuple[str, str, str]]:
    """What can start a connection from the internet: (title, detail, mark). Shared with the Firewall page."""
    rows = [(f'{str(f["protocol"]).upper()} port {f["wan_port"]}',
             f'anyone on the internet → {f["ip"]} port {f["destination_port"]}', "Open to all")
            for f in st.get("port_forwards", [])]
    if st.get("init_pending"):  # the record describes the last confirmed switch-on, not this one
        return rows + [("Admin access from the internet side", CANNOT_SAY, "Switch-on")]
    wa = st.get("wan_admin") or {}
    if wa.get("ssh_sources"):
        rows.append(("SSH with a key", f'from {wa["ssh_sources"]} → this gateway', "Set by the owner"))
    if wa.get("status_page"):
        rows.append(("This status page", "from the internet side → this gateway", "Set by the owner"))
    return rows


def _needs_a_person(st: dict) -> str:
    """Today's banners, as rows of one card, most serious first. Empty when nothing needs a person."""
    items: list[str] = []

    def add(text: str, kind: str = "warn", label: str = "Needs attention") -> None:
        items.append(f'<div class="row"><span class="pill {kind}">{label}</span><div class="grow">{text}</div></div>')

    init_pending = bool(st.get("init_pending"))
    if init_pending:
        add(f'{escape(INIT_WAITING)} What this page shows may not match what is running until it is confirmed or undone.',
            "warn", "Switch-on")
    if st.get("reset_unfinished"):
        add('<b>Reset not finished.</b> The firewall is off and some of its records are deleted. Run <span class="mono">fw-agent reset</span> on the gateway again.', "no", "Reset")
    elif st.get("off_unfinished"):
        add('<b>Switch-off not finished.</b> Routing is stopped, but the firewall rules may still be loaded on this machine. Run <span class="mono">fw-agent off</span> on the gateway again.', "no", "Off")
    elif not st.get("activated", True):
        if not init_pending:  # a pending first switch-on is not "off": its row above says why
            add('<b>The firewall is off.</b> Nothing is being blocked or routed by Agentic Router. Switch it on from the gateway with <span class="mono">fw-agent init</span>.', "no", "Off")
    elif not st.get("table_loaded", True):
        add('<b>The firewall rules are not loaded right now.</b> Something removed them from the running system. They are reloaded automatically within seconds; if this message stays, run <span class="mono">fw-agent init</span> on the gateway.', "no", "Not loaded")
    for e in st.get("needs_repair", []):
        add(f'Undoing "{escape(e["summary"])}" did not fully reach the running firewall. The rules on disk are correct; run <span class="mono">fw-agent repair</span> on the gateway. New changes are blocked until then.', "no", "Repair needed")
    wa = st.get("wan_admin") or {}
    if wa.get("ssh_problem"):
        add(f'<b>SSH from the WAN side is open, but it is not key-only.</b> {escape(str(wa["ssh_problem"]))}. Fix the SSH server settings on the gateway.', "no", "Not safe")
    if st["pending"]:
        p = st["pending"]
        add(f'Change "{escape(str(p.get("summary", "")))}" is applied and waiting for its lockout test. '
            f'It will be undone automatically at {_when(p.get("confirm_by"))} unless '
            f'<span class="mono">fw-agent confirm {escape(str(p["id"]))}</span> succeeds first.', "warn", "Lockout test")
    if wa.get("config_differs") and not init_pending:
        add('config.yaml has different admin settings that are not in force yet. Run <span class="mono">fw-agent init</span> on the gateway to switch to them.')
    for prop in st.get("proposals", []):
        add(f'Waiting for approval: "{escape(prop["summary"])}" (from {escape(prop.get("via", "?"))}). <a href="/proposal/{escape(prop["id"])}">View</a>')
    if not items:
        return ""
    n = len(items)
    return (f'<section class="card" style="border-color:#FDE68A"><div class="head"><h2>Needs a person</h2>'
            f'<span class="sub">{n} item{"s" if n != 1 else ""}</span></div>{"".join(items)}</section>')


def render_overview(st: dict) -> str:
    wan, lan = st["wan"], st["lan"]
    wa = st.get("wan_admin") or {}
    wan_parts = ([f"SSH with a key from {wa['ssh_sources']}"] if wa.get("ssh_sources") else []) + (["this status page"] if wa.get("status_page") else [])
    wan_note = (f' <b>Admin access from the WAN side:</b> {escape("; ".join(wan_parts))}.'
                if wan_parts and not st.get("init_pending") else "")
    pending = _needs_a_person(st)
    n_rules, learned = len(st["rules"]), sum(r["learned_ips"] for r in st["rules"])
    rules = ""
    for r in st["rules"]:
        badge = '<span class="pill ok">Allowed</span>' if r["enabled"] else '<span class="pill muted-pill">Paused</span>'
        dc, ips = r["domain_count"], r["learned_ips"]
        extra = f' · {dc} domain{"s" if dc != 1 else ""} · {ips} IP{"s" if ips != 1 else ""} learned' if dc else ""
        rules += f"""<div class="row"><div class="grow"><div style="font-weight:500">{escape(r["title"])}</div>
<div class="sub">{escape(r["plain"].split(": ", 1)[-1])}{extra}</div></div>{badge}<a href="/rule/{escape(r["id"])}">Details</a></div>"""
    let_in = "".join(
        f'<div class="row"><div class="grow"><div style="font-weight:500">{escape(t)}</div><div class="sub">{escape(d)}</div></div>'
        f'<span class="pill {"warn" if m == "Open to all" else "muted-pill"}">{escape(m)}</span></div>'
        for t, d, m in let_in_rows(st)
    ) or empty_let_in(st, not st.get("off_unfinished") and st.get("activated", True) and st.get("table_loaded", True))
    n_in = len(let_in_rows(st))
    in_count = "" if st.get("init_pending") else f'{n_in} {"entry" if n_in == 1 else "entries"}'
    if st.get("activated", True) and st.get("table_loaded", True):
        gateway_line = "Default: block everything"
    elif st.get("init_pending"):  # rules may already be live: not "off", not yet confirmed
        gateway_line = "Switch-on waiting for confirmation"
    else:
        gateway_line = "Not protecting right now"
    changes = ""
    for c in st["recent_changes"][:5]:
        status = {"confirmed": "", "pending_confirm": " · waiting for confirmation", "rolled_back": " · rolled back"}.get(c.get("status"), "")
        asked = str(c.get("command") or c.get("summary") or "")
        changes += f"""<div class="row"><div class="grow"><div>"{escape(asked)}"</div>
<div class="sub">{_when(c.get("time"))} · {escape(str(c.get("approved_by") or ""))} · via {escape(str(c.get("via") or ""))}{status}</div></div></div>"""
    blocks = "".join(
        f'<div class="row" style="font-size:13px"><div class="grow"><div class="mono">{escape(b["destination"])}</div><div class="sub">{escape(b["device"])}</div></div><b>{b["count"]}</b></div>'
        for b in st["recent_blocks"][:5]
    ) or '<div class="row sub">Nothing blocked in the last hour.</div>'
    return f"""{pending}
<section class="card" style="padding:16px 20px;display:flex;flex-wrap:wrap;gap:16px;align-items:center">
<div class="grow"><div class="sub">INTERNET · WAN</div><b>{escape(wan["name"])} · {escape(wan["state"])}</b><div class="sub mono">{escape(" ".join(wan["addresses"]) or "no address")}</div></div>
<div class="grow" style="padding:12px 14px;border-radius:10px;background:#F0FDFA;border:1px solid #99F6E4"><div class="sub" style="color:#0F5F58">THIS GATEWAY</div><b style="color:#134E4A">{gateway_line}</b><div class="sub" style="color:#0F5F58">Only the rules below are let through</div></div>
<div class="grow"><div class="sub">LOCAL NETWORK · LAN</div><b>{escape(lan["name"])} · {st["devices_seen"]} devices</b><div class="sub mono">{escape(st["lan_address"])}</div></div>
</section>
<div class="cols">
<section class="card c3"><div class="head"><h2>What is open</h2><a href="/firewall">Firewall</a></div>
<div class="group">Allowed out to the internet <span>{n_rules} rule{"s" if n_rules != 1 else ""} · {learned} address{"es" if learned != 1 else ""} learned</span></div>{rules}
<div class="group">Let in from the internet <span>{in_count}</span></div>{let_in}
<div class="group">Everything else <span>{st["blocked_packets"]:,} blocked since the last change</span></div>
<div class="row"><div class="grow"><div style="font-weight:500">Everything else</div>
<div class="sub">Including outside DNS servers, encrypted DNS (DoH/DoT) and QUIC</div></div><span class="pill no">Blocked</span><a href="/activity">Activity</a></div>
<div class="note"><b>Always on, the AI can't change these:</b> admin access from the LAN, DNS and DHCP for LAN devices, the gateway's own updates and time sync.{wan_note} <a href="/firewall">See the full list</a></div></section>
<div class="c2">
<section class="card"><div class="head"><h2>Recent changes</h2><a href="/activity/changes">All changes</a></div>{changes or '<div class="row sub">No changes yet.</div>'}</section>
<section class="card"><div class="head"><h2>Most blocked, last hour</h2><a href="/activity">All activity</a></div>{blocks}
</section>
<section class="card"><div class="head"><h2>Network</h2><a href="/network">Devices and names</a></div>
<div class="row sub">{st["devices_seen"]} devices seen · {st["reservation_count"]} fixed addresses · {st["dns_name_count"]} local names</div></section>
</div></div>"""


def firewall_admin(view: dict) -> dict | None:
    """The admin ports to state as fact: only those recorded when the firewall was switched on,
    and not while a new switch-on is waiting for confirmation."""
    return view.get("admin") if view.get("admin_in_force") and not view.get("init_pending") else None


def _where_how(plain: str) -> tuple[str, str]:
    """"Where to" and "How" from a rule's one-line description (policy.describe_rule)."""
    desc = plain.split(": ", 1)[-1]
    if " → " in desc:
        desc = desc.split(" → ", 1)[1]
    where, sep, how = desc.rpartition(" on ")
    if not sep:
        where, how = desc, ""
    return where, how


NO_RULES = '<div class="row sub">No outbound rules. Everything to the internet is blocked.</div>'
SWITCH_PATH = "/firewall/rule-set"
TOKEN_SECONDS = 600
FORM_FIELDS = ("set", "base", "expires", "set_hash", "token")
NEEDS_SCRIPT = "Switching rule sets needs this page's script."
STILL_IN_FORCE = "The previous rules are still in force."
SAVE_AGAIN = ("Gateway settings have changed since this set was saved. It must be saved again "
              "(in chat or with fw-agent) before it can be applied.")
RESTORE_FAILED = "Putting the previous rules back also failed. Run fw-agent repair on the gateway."
NOT_FROM_PAGE = "This request did not come from this page."
OUT_OF_DATE = "This page is out of date. Reload it and try again."


def page_token(secret: bytes, base: str, set_hash: str, set_id: str, expires) -> str:
    """The token a switch form carries: binds the live rules shown, the set file previewed, the set
    and the expiry time to this page process's own secret."""
    msg = f"{base}|{set_hash}|{set_id}|{expires}".encode()
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def _set_table(rules: list[str]) -> str:
    """A saved set's rules (describe_rule(full=True) lines), in the live table's columns."""
    rows = ""
    for text in rules:
        title, _, rest = str(text).partition(": ")
        who = rest.split(" → ", 1)[0] if " → " in rest else ""
        where, how = _where_how(str(text))
        rows += (f'<tr><td>{escape(title)}</td><td>{escape("All devices" if who == "all devices" else who)}</td>'
                 f'<td>{escape(where)}</td><td>{escape(how)}</td></tr>')
    if not rows:
        return NO_RULES
    return (f'<div style="overflow-x:auto"><table><tr><th>Rule</th><th>Who</th><th>Where to</th><th>How</th></tr>'
            f'{rows}</table></div>')


# The Firewall page's own script for rule sets. Trusted code written here only, run under the
# response's nonce. It never builds markup from set data: it clones the server-rendered template,
# and shows or hides elements that are already in the page.
SWITCH_SCRIPT = """(function(){
var t=document.getElementById('rs-tpl'),f=document.getElementById('rs-forms');if(!t||!f)return;
document.getElementById('rs-slot').appendChild(t.content.cloneNode(true));
document.getElementById('rs-flow').appendChild(f.content.cloneNode(true));
document.getElementById('rs-noscript').hidden=true;
var sel=document.getElementById('rs'),go=document.getElementById('rs-go'),cur=sel.getAttribute('data-current');
function each(q,fn){Array.prototype.forEach.call(document.querySelectorAll(q),fn);}
function hideAsks(){each('.rs-ask',function(x){x.hidden=true;});}
function show(){var v=sel.value,pv=v!==cur;
document.getElementById('rs-live').hidden=pv;
each('.rs-set',function(x){x.hidden=!pv||x.getAttribute('data-set')!==v;});
var now=document.getElementById('rs-now'),stays=document.getElementById('rs-stays');
var can=false;each('.rs-ask',function(x){if(x.getAttribute('data-set')===v)can=true;});
if(now)now.hidden=pv;if(stays)stays.hidden=!pv;go.hidden=!pv||!can;hideAsks();}
sel.addEventListener('change',show);
go.addEventListener('click',function(){hideAsks();each('.rs-ask',function(x){if(x.getAttribute('data-set')===sel.value)x.hidden=false;});});
each('.rs-cancel',function(b){b.addEventListener('click',hideAsks);});
each('.rs-ask',function(x){x.addEventListener('submit',function(){each('.rs-ask button',function(b){b.disabled=true;});x.querySelector('.note').hidden=true;x.querySelector('.rs-working').hidden=false;sel.disabled=true;go.hidden=true;});});
var fl=document.querySelector('.rs-flash');if(fl){setTimeout(function(){fl.classList.remove('rs-flash');},2500);if(location.search.indexOf('switched=')>=0&&history.replaceState)history.replaceState(null,'',location.pathname);}
show();})();"""


def _switch_card(live_table: str, switch: dict, protecting: bool, init_pending: bool) -> str:
    """The "Allowed out to the internet" card with the rule-set dropdown (setting on). Every value
    from `switch` is escaped here: set names and rules come from files on disk (rule 4f)."""
    blocked = switch.get("blocked")
    if blocked is None and (not protecting or init_pending):  # rule 42: never state what it can't know
        blocked = "The firewall is not protecting right now."
    notes = ""
    result = switch.get("result")  # the name of the set just switched to
    if switch.get("error"):
        notes += f'<div class="banner" {RED}>{escape(str(switch["error"]))}</div>'
    head = '<div class="head rs-head"><h2>Allowed out to the internet</h2>'
    if blocked:
        if result:
            notes = f'<div class="done">{escape(str(result))} is active.</div>' + notes
        return (f'<section class="card">{head}</div><div class="rs-line">{escape(str(blocked))}</div>{notes}'
                f'<div id="rs-live">{live_table}</div></section>')
    sets = switch.get("sets") or []
    current = switch.get("in_force")
    if current not in {s["id"] for s in sets}:
        current = None
    now_name = next((s["name"] for s in sets if s["id"] == current), None)
    if now_name is None:
        now_line, stays_line = "Unsaved changes are in force.", "Unsaved changes stay in force until you apply."
    else:
        now_line, stays_line = f"{now_name} is in force.", f"{now_name} stays in force until you apply."
    options = '<option value="" selected>Unsaved changes</option>' if current is None else ""
    for s in sets:
        sel = " selected" if s["id"] == current else ""
        label = str(s["name"]) + (" (save again first)" if s.get("needs_saving_again") else "")
        options += f'<option value="{escape(str(s["id"]))}"{sel}>{escape(label)}</option>'
    host = escape(os.uname().nodename)
    forms = tables = ""
    for s in sets:
        sid, name = escape(str(s["id"])), escape(str(s["name"]))
        stale = f'<div class="rs-line">{escape(SAVE_AGAIN)}</div>' if s.get("needs_saving_again") else ""
        tables += f'<div class="rs-set pv" data-set="{sid}" hidden>{stale}{_set_table(s.get("rules") or [])}</div>'
        if s["id"] == current or s.get("needs_saving_again"):  # no Apply for a set that must be saved again
            continue
        hidden = "".join(f'<input type="hidden" name="{k}" value="{escape(str(v))}">' for k, v in (
            ("set", s["id"]), ("base", switch.get("base", "")), ("expires", switch.get("expires", "")),
            ("set_hash", s.get("set_hash", "")), ("token", s.get("token", ""))))
        forms += (f'<form method="post" action="{SWITCH_PATH}" class="rs-ask" data-set="{sid}" hidden>'
                  f'<div class="note">Make <b>{name}</b> active on {host}?<div class="rs-buttons">'
                  f'<button type="submit">Apply {name}</button><button type="button" class="rs-cancel">Cancel</button>'
                  f'</div></div><div class="rs-working" hidden>Switching to <b>{name}</b>&hellip; '
                  f'this takes a few seconds.<span class="rs-spin"></span></div>{hidden}</form>')
    controls = (f'<template id="rs-tpl"><div class="rs-controls"><label for="rs" class="sub">Rule set</label>'
                f'<select id="rs" data-current="{escape(current or "")}">{options}</select>'
                f'<button type="button" id="rs-go" hidden>Apply</button></div></template>')
    return (f'<section class="card">{head}<div id="rs-slot"></div>{controls}</div>'
            f'<div class="rs-line{" rs-flash" if result else ""}" id="rs-now">{escape(now_line)}</div>'
            f'<div class="rs-line" id="rs-stays" hidden>{escape(stays_line)}</div>'
            f'<div class="rs-line" id="rs-noscript">{escape(NEEDS_SCRIPT)}</div>{notes}'
            f'<div id="rs-flow"></div><template id="rs-forms">{forms}</template>'
            f'<div id="rs-live">{live_table}</div>{tables}</section>')


def render_firewall(st: dict, admin: dict | None = None, state: str = "protecting",
                    switch: dict | None = None) -> str:
    """Everything that is let through. `admin` is Engine.settings_view()["admin"] (ports in force);
    `state` is Engine.page_state(), the same the pill shows. Only a protecting gateway enforces it.
    `switch` is the rule-set dropdown's data (status_page_can_switch_sets on); None leaves the card
    exactly as it is without the setting."""
    protecting = state == "protecting"
    rule_rows = ""
    for r in st["rules"]:
        where, how = _where_how(r["plain"])
        who = ", ".join(r["devices"]) or "All devices"
        paused = "" if r["enabled"] else ' <span class="pill muted-pill">Paused</span>'
        rule_rows += (f'<tr><td>{escape(r["title"])}{paused}</td><td>{escape(who)}</td><td>{escape(where)}</td>'
                      f'<td>{escape(how)}</td><td>{_fmt_bytes(r["bytes"])}</td>'
                      f'<td><a href="/rule/{escape(r["id"])}">Details</a></td></tr>')
    rules = (f'<div style="overflow-x:auto"><table><tr><th>Rule</th><th>Who</th><th>Where to</th><th>How</th><th>Used</th><th></th></tr>'
             f'{rule_rows}</table></div>') if rule_rows else NO_RULES
    forwards = st.get("port_forwards", [])
    in_rows = ""
    for f in forwards:
        proto, wport, ip, dport = str(f["protocol"]).upper(), f["wan_port"], f["ip"], f["destination_port"]
        in_rows += (f'<tr><td>{escape(f"{proto} port {wport}")}</td><td>{escape(f"{ip} port {dport}")}</td><td>Anyone on the internet</td>'
                    f'<td>{escape(f"Anything on the internet that reaches this gateway on {proto} port {wport} is passed to {ip} on port {dport}.")}</td></tr>')
    for title, detail, _mark in let_in_rows(st)[len(forwards):]:
        in_rows += (f'<tr><td>{escape(title)}</td><td>This gateway</td><td>{escape(detail)}</td>'
                    f'<td>Set by the owner in config.yaml, not by the AI.</td></tr>')
    let_in = (f'<div style="overflow-x:auto"><table><tr><th>Arrives on</th><th>Goes to</th><th>Who can connect</th><th>In plain English</th></tr>'
              f'{in_rows}</table></div>') if in_rows else empty_let_in(st, protecting)
    admin = admin or {}
    ports = ", ".join(str(x) for x in admin.get("admin_tcp_ports") or [])
    web = admin.get("web_port")
    lan_admin = ("SSH on port " + ports if ports else "SSH") + (f" and this status page on port {web}" if web else "") + ", from the LAN."
    wa = st.get("wan_admin") or {}
    wan_parts = ([f"SSH with a key from {wa['ssh_sources']}"] if wa.get("ssh_sources") else []) + (["this status page"] if wa.get("status_page") else [])
    wan_text = "; ".join(wan_parts) if wan_parts else "Off"
    if st.get("init_pending"):  # the record describes the last confirmed switch-on, not this one
        wan_text = CANNOT_SAY
    always = [
        ("Admin access from the LAN", lan_admin),
        ("DNS and DHCP for LAN devices", "The gateway answers DNS and hands out addresses on the LAN."),
        ("The gateway's own traffic", "The gateway's own updates and time sync."),
        ("Admin access from the internet side", wan_text),
    ]
    always_rows = "".join(
        f'<div class="row"><div class="grow"><div style="font-weight:500">{escape(t)}</div><div class="sub">{escape(d)}</div></div></div>'
        for t, d in always)
    warning = "" if protecting else (
        f'<div class="banner" {RED}>The firewall is not protecting right now, so this page shows what is set up, '
        'not what is being enforced. See the <a href="/">Overview</a>.</div>')
    return (warning
            + intro("Firewall", "Everything that is let through. Anything not on this page is blocked." if protecting
                    else "What is set up to be let through.")
            + (f'<section class="card"><div class="head"><h2>Allowed out to the internet</h2></div>{rules}</section>'
               if switch is None else _switch_card(rules, switch, protecting, bool(st.get("init_pending"))))
            + f'<section class="card"><div class="head"><h2>Let in from the internet</h2></div>{let_in}</section>'
            + f'<section class="card"><div class="head"><h2>Always on</h2><a href="/settings">Settings</a></div>{always_rows}'
            + '<div class="note">The AI can\'t change these.</div></section>')


def render_settings(view: dict) -> str:
    """How the gateway is set up, from Engine.settings_view() only. Holds no secrets or file locations."""
    a = view["admin"]
    why = view.get("admin_why_not")
    init_pending = bool(view.get("init_pending"))
    if init_pending:
        admin_note = f"{INIT_WAITING} These may not match what is running until it is confirmed or undone."
    elif view.get("admin_in_force"):
        admin_note = "In force since the last fw-agent init."
    elif why == "off":
        admin_note = "From config.yaml. Not in force: the firewall is off."
    elif why == "no_record":
        admin_note = "From config.yaml. There is no record of what the firewall was switched on with; run fw-agent init to make one."
    else:
        admin_note = "From config.yaml. Not in force."
    differs = ("config.yaml has different admin settings that are not in force yet. "
               "Run fw-agent init on the gateway to switch to them.") if view.get("admin_differs") and not init_pending else ""
    off = why == "off" and not init_pending  # a first switch-on awaiting confirmation is not "off"
    if off:
        built_note = "From config.yaml. Not in force: the firewall is off."
    elif why == "off":
        built_note = admin_note
    else:
        built_note = {True: "Matches the rules that are running.",
                      False: "config.yaml has been edited; these take effect with the next applied change or fw-agent init."
                      }.get(view.get("built_matches"), "Could not compare with the rules that are running.")

    def note(text: str) -> str:
        return f'<div class="note">{escape(text)}</div>' if text else ""

    def card(title: str, notes: str, rows: list[tuple[str, str]]) -> str:
        dl = "".join(f"<dt>{escape(k)}</dt><dd>{escape(v)}</dd>" for k, v in rows)
        return f'<section class="card"><div class="head"><h2>{escape(title)}</h2></div>{notes}<dl>{dl}</dl></section>'

    rng = view.get("dhcp_range")
    devices = view.get("devices") or []
    device_text = "; ".join(
        f'{d["name"]} ({d["mac"]}' + (f', fixed address {d["ip"]}' if d.get("ip") else "") + ")" for d in devices
    ) or "None named, so rules apply to all devices"
    ports = ", ".join(str(x) for x in a.get("admin_tcp_ports") or [])
    lan_admin = ("SSH on port " + ports if ports else "SSH") + f" · this status page on port {a.get('web_port')}"
    src = a.get("wan_sources_plain")
    yn = lambda b: "Yes" if b else "No"
    admin_notes = note(admin_note) + note(differs)
    dl = lambda rows: "<dl>" + "".join(f"<dt>{escape(k)}</dt><dd>{escape(v)}</dd>" for k, v in rows) + "</dl>"
    first = [("Unconfirmed changes undo after", f"{view.get('rollback_seconds')} seconds · applies from the next change"),
             ("Chat assistant can apply changes", yn(view.get("chat_can_apply"))
              + ". A chat session that is already open keeps the tools it started with.")]
    built = [("QUIC (UDP 443) for web rules", "Allowed" if view.get("allow_quic") else "Blocked"),
             ("Blocked traffic is logged", yn(view.get("log_blocked")))]
    if off:
        behaviour = card("Behaviour", note(built_note), first + built)
    else:
        behaviour = ('<section class="card"><div class="head"><h2>Behaviour</h2></div>'
                     + dl(first) + note(built_note) + dl(built) + "</section>")
    return (intro("Settings", "How this gateway is set up. The owner sets these in config.yaml on the gateway; "
                              "the AI can't change them and nor can this page.")
            + card("Network ports", admin_notes, [
                ("Internet side (WAN)", str(a.get("wan_if"))), ("Local side (LAN)", str(a.get("lan_if"))),
                ("Gateway's LAN address", str(a.get("lan_address")))])
            + card("Addresses and names", note(built_note), [
                ("Addresses handed out", f"{rng[0]} to {rng[1]}" if rng else "Not handed out"),
                ("Names are looked up at", ", ".join(str(x) for x in view.get("upstream_dns") or []) or "None set"),
                ("Named devices", device_text)])
            + card("Admin access", admin_notes, [
                ("From the LAN", lan_admin),
                ("SSH from the internet side", f"With a key, from {src}" if src else "Off"),
                ("Status page from the internet side", "On" if a.get("wan_status_page") else "Off")])
            + behaviour)


def render_rule(st: dict, rule_id: str, raw_rules: str) -> str | None:
    r = next((x for x in st["rules"] if x["id"] == rule_id), None)
    if not r:
        return None
    rows = "".join(
        f'<tr><td class="mono">{escape(d)}</td><td>{escape(domain_reason(d) or "Added by you")}</td></tr>' for d in r["domains"]
    )
    dom_table = f'<section class="card"><div class="head"><h2>Domains in this rule</h2><span class="sub">{r["learned_ips"]} IPs learned · subdomains included</span></div><div style="overflow-x:auto"><table><tr><th>Domain</th><th>Why it\'s needed</th></tr>{rows}</table></div></section>' if rows else ""
    nets = f'<section class="card" style="padding:16px 20px"><h2>Addresses</h2><div class="mono">{escape(", ".join(r["cidrs"]))}</div></section>' if r["cidrs"] else ""
    mine = "\n".join(l for l in raw_rules.splitlines() if f"fwagent:{rule_id}\"" in l or f"r_{rule_id.replace('-', '_')}_" in l)
    return f"""<a href="/firewall">← Back to Firewall</a>
<div><h1 style="margin:0;font-size:24px;font-weight:600">{escape(r["title"])}</h1>
<div class="sub">Added {_when(r["created_at"])}{(' from "' + escape(r["source"]) + '"') if r["source"] else ""}</div></div>
<section class="card" style="padding:16px 20px"><h2 style="margin-bottom:8px">In plain English</h2><p style="margin:0">{escape(r["plain"])}</p></section>
<div class="cols"><div class="c3" style="display:flex;flex-direction:column;gap:20px">{dom_table}{nets}</div>
<div class="c2"><section class="card" style="padding:16px 20px"><h2>Applies to</h2><p>{escape(", ".join(r["devices"]) or "All LAN devices")}</p>
<h2>Traffic allowed since last rule change</h2><p style="font-size:22px;font-weight:600;margin:4px 0">{_fmt_bytes(r["bytes"])}</p></section>
<section class="card" style="padding:16px 20px"><h2 style="margin-bottom:10px">Raw rules</h2><pre>{escape(mine or "(not active)")}</pre></section></div></div>"""


def render_proposal(prop: dict, is_open: bool) -> str:
    # Warnings come first, so nothing in the change can push them out of sight.
    warns = "".join(f'<div class="banner" {RED}><b>Warning:</b> {escape(str(w))}</div>' for w in prop.get("warnings", []))
    diff = "".join(f'<div class="row mono" style="font-size:13px;white-space:pre-wrap">{escape(str(d))}</div>' for d in prop.get("diff", []))
    if is_open:
        actions = (f'<p class="sub">This page only shows the change. To apply it, approve it in your chat with the agent, '
                   f'or run <span class="mono">fw-agent approve {escape(str(prop["id"]))}</span> on the gateway.</p>')
    else:
        actions = '<p class="sub">This proposal is no longer waiting: it was applied, discarded, has expired, or the rules changed since it was made.</p>'
    asked = f'<p>Request: "{escape(str(prop["command"]))}"</p>' if prop.get("command") else ""
    return f"""<a href="/">← Back to overview</a>
<section class="card" style="padding:16px 20px"><h2>Proposed change: {escape(str(prop.get("summary", "")))}</h2>
<p class="sub">From {escape(str(prop.get("via", "?")))} · {_when(prop.get("created_at"))}</p>{asked}
{warns}{diff}{actions}</section>"""


class StatusServer(ThreadingHTTPServer):
    """One listener of the status page. `engine` is this server's own copy for reading, so a page
    view can never change the settings the recovery loop works with. With `device`, the socket is
    tied to that network port and never answers on another one. `wan` marks the WAN-side listener."""
    daemon_threads = True

    def __init__(self, address: tuple[str, int], engine: Engine, device: str | None = None, wan: bool = False,
                 tls: ssl.SSLContext | None = None):
        self.engine, self.device, self.wan, self.port, self.tls = engine, device, wan, address[1], tls
        self.scheme = "https" if tls else "http"
        self.form_secret = secrets.token_bytes(32)  # signs this listener's rule-set forms; memory only
        super().__init__(address, Handler)

    def get_request(self):
        conn, addr = super().get_request()
        if self.tls:
            # HTTPS only. The handshake happens on first read, in the request's own thread and
            # under its idle timeout, so a client that connects and says nothing can't hold up
            # everyone else. Plain HTTP sent to this port fails the handshake and gets nothing.
            conn = self.tls.wrap_socket(conn, server_side=True, do_handshake_on_connect=False)
        return conn, addr

    def handle_error(self, request, client_address) -> None:
        pass  # a failed handshake or a dropped connection is not worth a traceback in the journal

    def server_bind(self) -> None:
        if self.device:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.device.encode())
        super().server_bind()


def make_server(engine: Engine, host: str, port: int, device: str | None = None, wan: bool = False,
                tls: ssl.SSLContext | None = None) -> StatusServer:
    return StatusServer((host, port), copy.copy(engine), device, wan, tls)


def tls_context(cert, key) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def listeners(config) -> list[tuple[str, str, bool]]:
    """(address, network port, is the WAN side) for each listener the config asks for."""
    out = [(config.lan_ip, config.lan_if, False)]
    if config.wan_status_page:
        out.append(("0.0.0.0", config.wan_if, True))
    return out


def host_allowed(hosts: list[str], here: str, port: int, scheme: str) -> bool:
    """Exactly one Host header, naming the address the request arrived at. The port may be left
    out only when it is the scheme's default one, as browsers do."""
    default_port = {"http": 80, "https": 443}.get(scheme)
    allowed = {f"{here}:{port}"} | ({here} if port == default_port else set())
    return len(hosts) == 1 and hosts[0] in allowed


VIEW_ONLY = "This page is view-only. Changes are made with fw-agent on the gateway."
VIEW_ONLY_EXCEPT_SETS = ("This page is view-only, except for switching rule sets on the Firewall page. "
                         "Other changes are made with fw-agent on the gateway.")


class Handler(BaseHTTPRequestHandler):
    timeout = 15  # seconds a connection may stay idle
    _failures: dict[str, list[float]] = {}
    _failures_lock = threading.Lock()
    MAX_FAILURES, FAILURE_WINDOW = 10, 300

    def log_message(self, fmt, *args):  # keep the journal quiet
        pass

    @property
    def engine(self) -> Engine:
        return self.server.engine

    def __getattr__(self, name: str):
        # The page is view-only: every method except GET (POST, PUT, DELETE, HEAD, anything made
        # up) gets the same refusal, without touching the engine.
        if name.startswith("do_"):
            return self._view_only
        raise AttributeError(name)

    def _switching(self) -> bool:
        """Whether the setting allows rule-set switching, as last read (for wording only)."""
        try:
            return self.server.engine.config.status_page_can_switch_sets is True
        except Exception:
            return False

    def _view_only(self) -> None:
        text = VIEW_ONLY_EXCEPT_SETS if self._switching() else VIEW_ONLY
        data = b"" if self.command == "HEAD" else text.encode()
        self.send_response(405)
        self.send_header("Allow", "GET")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(text.encode())) if self.command == "HEAD" else str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _wan_ok(self) -> bool:
        """The WAN-side listener serves only while the firewall is protecting it: the gateway is
        switched on, its rules are loaded, and the settings in force allow the page on this port."""
        if not self.server.wan:
            return True
        try:
            eng, was = self.engine, self.engine._confirmed_admin()
            ok = bool(was and was.get("wan_status_page") is True and was.get("web_port") == self.server.port
                      and (self.server.device is None or was.get("wan_if") == self.server.device)
                      and eng._table_state() is True)
        except Exception:
            ok = False
        if not ok:
            self._plain(503, "The status page is not available from this side right now.")
        return ok

    # ---- request checks
    def _host_ok(self) -> bool:
        """Only answer requests addressed to the very address they arrived at. This stops a web
        page on another site from reaching the status page through a DNS trick."""
        here, port = self.connection.getsockname()[0], self.server.port
        if host_allowed(self.headers.get_all("Host") or [], here, port, self.server.scheme):
            return True
        self._plain(421, f"Open the status page by its address: {self.server.scheme}://{here}:{port}/")
        return False

    def _too_many_failures(self) -> bool:
        now = time.time()
        with self._failures_lock:
            recent = [t for t in self._failures.get(self.client_address[0], []) if now - t < self.FAILURE_WINDOW]
            self._failures[self.client_address[0]] = recent
            return len(recent) >= self.MAX_FAILURES

    def _auth(self) -> bool:
        if self._too_many_failures():
            self._plain(429, "Too many wrong passwords. Wait five minutes and try again.")
            return False
        try:
            # Always the login settings as they are in config.yaml NOW, so a rotated password
            # stops working at once. If they can't be read, refuse.
            web_user, web_hash = self.engine.credentials()
        except Exception as e:
            self._plain(503, f"The status page is locked because its settings can't be read: {e}")
            return False
        hdr = self.headers.get("Authorization", "")
        if hdr.startswith("Basic "):
            try:
                user, _, pw = base64.b64decode(hdr[6:]).decode().partition(":")
                if hmac.compare_digest(user.encode(), web_user.encode()) and check_password(pw, web_hash):
                    self.user = user
                    return True
            except Exception:
                pass
            with self._failures_lock:
                self._failures.setdefault(self.client_address[0], []).append(time.time())
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Gateway firewall"')
        self.send_header("Content-Length", "0")
        self.end_headers()
        return False

    # ---- responses
    def _plain(self, code: int, text: str) -> None:
        data = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send(self, html: str, code: int = 200) -> None:
        nonce = secrets.token_urlsafe(16)
        data = html.replace(NONCE_MARK, nonce).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
                         "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def _error(self, e: Exception, code: int) -> None:
        self._send(self._bare("Problem", f'<div class="banner" {RED}>{escape(str(e))}</div><p><a href="/">Back to overview</a></p>'), code)

    def _bare(self, title: str, body: str) -> str:
        """A page outside the menu (problem, not found), with the same header as the others."""
        return page(title, "", body, switching=self._switching())

    # ---- pages
    def do_GET(self):
        try:
            if self._wan_ok() and self._host_ok() and self._auth():
                self._get(urlparse(self.path).path)
        except (EngineError, PolicyError) as e:
            self._error(e, 409)
        except (BrokenPipeError, ConnectionError, TimeoutError):
            pass
        except Exception as e:  # never a traceback or a dropped connection
            self._error(RuntimeError(f"Unexpected problem ({type(e).__name__}). See `fw-agent status` on the gateway."), 500)

    def _page(self, title: str, active: str, body: str, state: str | None = None, **kw) -> str:
        return page(title, active, body, state=state or self.engine.page_state(),
                    switching=bool(self.engine.config.status_page_can_switch_sets), **kw)

    # ---- the Firewall page and its one POST (rule-set switch)
    def _set_hash(self, set_id: str) -> str | None:
        if set_id == rulesets.EMPTY_ID:
            return "builtin"
        return rulesets.file_hash(self.engine.config.sets_dir, set_id)

    def _switch_view(self, result: str | None, error: str | None) -> dict | None:
        """The dropdown's data, or None while the setting is off. The config was re-read for this
        request by `_auth` (Engine.credentials)."""
        eng = self.engine
        if not eng.config.status_page_can_switch_sets:
            return None
        view = {"sets": [], "in_force": None, "blocked": eng.switch_blocked(), "base": "", "expires": 0,
                "result": result, "error": error}
        if view["blocked"]:
            return view
        base = eng.policy_hash()  # first: a change made after this is refused, never applied unseen
        expires = int(time.time()) + TOKEN_SECONDS
        first = {s["id"]: self._set_hash(s["id"]) for s in eng.rule_sets()["sets"]}
        info = eng.rule_sets()
        for s in info["sets"]:
            h = self._set_hash(s["id"])
            # The file read for the preview must be the one the token binds: a file that changed
            # while the page was being built is left out until the next load.
            if h is None or first.get(s["id"]) != h:
                continue
            token = page_token(self.server.form_secret, base, h, s["id"], expires)
            view["sets"].append({**s, "set_hash": h, "token": token})
        view.update(in_force=info["in_force"], base=base, expires=expires)
        return view

    def _switched_message(self, query: str) -> str | None:
        """The set's name for /firewall?switched=<id>, when that id is a kept switch."""
        ids = parse_qs(query).get("switched") or []
        if len(ids) != 1 or not re.fullmatch(r"[a-f0-9]{8,32}", ids[0]):
            return None
        e = self.engine._entry(ids[0])
        if (e and e.get("status") == "confirmed" and e.get("applied_origin") == "page"
                and e.get("kind") == "switch" and isinstance(e.get("set_name"), str)):
            return e["set_name"]
        return None

    def _firewall(self, result: str | None = None, error: str | None = None, code: int = 200) -> None:
        eng = self.engine
        state = eng.page_state()  # one reading for both the pill and the page's own wording
        switch = self._switch_view(result, error)
        body = render_firewall(eng.status(), firewall_admin(eng.settings_view()), state, switch)
        script = SWITCH_SCRIPT if switch is not None and not switch.get("blocked") else ""
        self._send(self._page("Firewall", "firewall", body, state=state, script=script), code)

    def do_POST(self):
        # Exactly one address takes a POST; every other one is refused as before, without
        # touching the engine.
        if self.path != SWITCH_PATH:
            return self._view_only()
        try:
            if self._wan_ok() and self._host_ok() and self._auth():
                self._switch()
        except (EngineError, PolicyError) as e:
            self._error(e, 409)
        except (BrokenPipeError, ConnectionError, TimeoutError):
            pass
        except Exception as e:  # never a traceback or a dropped connection
            self._error(RuntimeError(f"Unexpected problem ({type(e).__name__}). See `fw-agent status` on the gateway."), 500)

    def _form(self) -> dict | None:
        """The POST body as exactly the expected fields, each once; None after answering a refusal."""
        if self.headers.get_all("Transfer-Encoding"):
            self._plain(400, "This request is not in the expected form.")
            return None
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,6}", lengths[0].strip()):
            self._plain(400, "This request is not in the expected form.")
            return None
        n = int(lengths[0])
        if n > 2048:
            self._plain(413, "This request is too large.")
            return None
        ctype = (self.headers.get_all("Content-Type") or [""])
        if len(ctype) != 1 or ctype[0].split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            self._plain(415, "This request is not in the expected form.")
            return None
        body = self.rfile.read(n)
        try:
            pairs = parse_qsl(body.decode("ascii"), keep_blank_values=True, strict_parsing=True,
                              max_num_fields=len(FORM_FIELDS))
        except (UnicodeDecodeError, ValueError):
            pairs = None
        if len(body) != n or pairs is None or sorted(k for k, _ in pairs) != sorted(FORM_FIELDS):
            self._plain(400, "This request is not in the expected form.")
            return None
        return dict(pairs)

    def _same_origin(self) -> bool:
        """The browser says the form was sent from this page: its Origin (or, without one, its
        Referer) names the very address this request was made to. Origin "null" is a refusal."""
        own = f"{self.server.scheme}://{self.headers.get('Host')}"
        origins = self.headers.get_all("Origin") or []
        if origins:
            return len(origins) == 1 and origins[0] == own
        referers = self.headers.get_all("Referer") or []
        return len(referers) == 1 and referers[0].startswith(own + "/")

    def _token_ok(self, f: dict) -> bool:
        if not (rulesets_id_ok(f["set"]) and re.fullmatch(r"[0-9a-f]{16}", f["base"])
                and re.fullmatch(r"[0-9]{1,12}", f["expires"]) and re.fullmatch(r"[0-9a-f]{64}|builtin", f["set_hash"])
                and re.fullmatch(r"[0-9a-f]{64}", f["token"])):
            return False
        want = page_token(self.server.form_secret, f["base"], f["set_hash"], f["set"], f["expires"])
        return hmac.compare_digest(want, f["token"]) and int(f["expires"]) >= time.time()

    def _after_failure(self, e: Exception) -> str:
        """What to say about the rules in force after a switch did not happen (rules 4c, 4g)."""
        change_id = getattr(e, "change_id", None)
        entry = self.engine._entry(change_id) if change_id else None
        status = entry.get("status") if entry else None
        if status is None or status == "failed":   # refused before going live, or put back
            return STILL_IN_FORCE
        if status == NEEDS_REPAIR:
            return RESTORE_FAILED
        return "Run fw-agent status on the gateway to see which rules are in force."

    def _switch(self) -> None:
        eng = self.engine
        if not eng.config.status_page_can_switch_sets:  # config was just re-read by _auth
            return self._plain(403, "Switching rule sets from this page is turned off, so nothing was changed.")
        f = self._form()
        if f is None:
            return
        if not self._same_origin():
            return self._plain(403, NOT_FROM_PAGE)
        if not self._token_ok(f):
            return self._firewall(error=OUT_OF_DATE, code=403)
        try:
            entry = eng.switch_to_set(f["set"], f["base"], f["set_hash"], self.client_address[0])
        except (EngineError, PolicyError) as e:
            return self._firewall(error=f"{e} {self._after_failure(e)}", code=409)
        self.send_response(303)
        self.send_header("Location", f"/firewall?switched={entry['id']}")
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _get(self, path: str) -> None:
        eng = self.engine
        if path == "/":
            return self._send(self._page("Overview", "overview", render_overview(eng.status()), refresh=True))
        if m := re.fullmatch(r"/rule/([a-z0-9\-]{1,41})", path):
            raw = eng.sys.run(["nft", "list", "table", "inet", "fwagent"], check=False, mutating=False)
            body = render_rule(eng.status(), m.group(1), raw)
            return self._send(self._page("Rule", "firewall", body) if body else self._bare("Not found", "<p>No such rule.</p>"), 200 if body else 404)
        if path in ("/firewall", "/port-forwarding", "/rdp"):
            return self._firewall(result=self._switched_message(urlparse(self.path).query))
        if m := re.fullmatch(r"/(?:network|dhcp|lan|dns)|/(?:network|dns)/lookup/([A-Za-z0-9.-]{1,253})", path):
            body = intro("Network", "The devices on the LAN, the addresses they are given and the names they can be reached by.") + render_network(
                eng.config.dnsmasq_path, eng.lease_file, eng.config.lan_network, eng.config.dhcp_range,
                eng.config.lan_ip, m[1])
            return self._send(self._page("Network", "network", body))
        if m := re.fullmatch(r"(?:/activity/dns|/dns/queries|/lan)(?:/([0-9a-fA-F:.]{2,45})(?:/(reverse)|/lookup/([A-Za-z0-9.-]{1,253}))?)?", path):
            addr, reverse, name = m.groups()
            if addr:
                try:
                    ipaddress.ip_address(addr)
                except ValueError:
                    return self._plain(404, "Invalid client address")
            body = render_queries(eng.config.dnsmasq_path, eng.lease_file, eng.dns_log, eng.config.lan_ip,
                                  selected=addr, hostname=name, reverse=bool(reverse))
            return self._send(self._page("DNS lookups", "activity", ACTIVITY_INTRO + activity_tabs("dns") + body))
        if path in ("/activity", "/blocked"):
            body = render_activity_blocked(eng.recent_blocks(since="-24h", top=50))
            return self._send(self._page("Activity", "activity", ACTIVITY_INTRO + activity_tabs("blocked") + body))
        if path in ("/activity/changes", "/history"):
            body = render_activity_changes(list(reversed(eng.store.history()))[:200])
            return self._send(self._page("Activity", "activity", ACTIVITY_INTRO + activity_tabs("changes") + body))
        if path == "/settings":
            return self._send(self._page("Settings", "settings", render_settings(eng.settings_view())))
        if path == "/raw":
            raw = eng.sys.run(["nft", "list", "table", "inet", "fwagent"], check=False, mutating=False)
            return self._send(self._page("Raw rules", "raw", intro("Raw rules", "Exactly what is loaded in the running firewall, as the system reports it. Everything on the other pages is built from this.") + f'<section class="card" style="padding:16px 20px"><h2 style="margin-bottom:10px">Active nftables rules</h2><pre>{escape(raw or "(table not loaded)")}</pre></section>'))
        if m := re.fullmatch(r"/proposal/([a-f0-9]{8,32})", path):
            try:
                prop = eng.store.load_proposal(m.group(1))
            except PolicyError:
                return self._send(self._bare("Not found", "<p>No such proposal.</p>"), 404)
            is_open = any(p["id"] == prop["id"] for p in eng.open_proposals())
            return self._send(self._page("Proposed change", "overview", render_proposal(prop, is_open)))
        self._send(self._bare("Not found", "<p>Not found.</p>"), 404)


def rulesets_id_ok(set_id: str) -> bool:
    return isinstance(set_id, str) and rulesets._ID.fullmatch(set_id) is not None


def _recovery_loop(engine: Engine, every: int = 10) -> None:
    """Undo unconfirmed changes past their deadline in case a watchdog died, and reload the
    rules if something removed them."""
    while True:
        time.sleep(every)
        try:
            engine.recover_expired()
        except Exception:
            pass


def serve(engine: Engine) -> None:
    if not engine.config.web_password_hash:
        raise RuntimeError("set admin.web_password_hash in config.yaml first (run: fw-agent hash-password)")
    cfg = engine.config
    Handler._failures = {}
    # Each listener is tied to its own network port (not for dry runs and the test doubles, whose
    # port names don't exist on the machine they run on).
    tied = engine.sys.ties_ports and not engine.sys.dry_run
    # A real gateway serves HTTPS only, with its own certificate (made on first start).
    tls = tls_context(*engine.ensure_certificate()) if engine.page_scheme() == "https" else None
    servers = [make_server(engine, host, cfg.web_port, device=device if tied else None, wan=wan, tls=tls)
               for host, device, wan in listeners(cfg)]
    threading.Thread(target=_recovery_loop, args=(engine,), daemon=True).start()
    where = f"LAN, and the WAN port {cfg.wan_if}" if len(servers) > 1 else "LAN only"
    mode = "view-only, except rule sets" if cfg.status_page_can_switch_sets else "view-only"
    print(f"Status page on {engine.page_scheme()}://{cfg.lan_ip}:{cfg.web_port}/ ({where}); {mode}", flush=True)
    if tls:
        print(f"Certificate fingerprint (SHA-256): {engine.certificate_fingerprint()}", flush=True)
    for extra in servers[1:]:
        threading.Thread(target=extra.serve_forever, daemon=True).start()
    servers[0].serve_forever()
