"""Read-only DHCP and DNS diagnostics for the gateway status page."""
from __future__ import annotations

import ipaddress
import re
import subprocess
from datetime import datetime, timedelta
from html import escape
from itertools import islice

MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.I)
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST = re.compile(rf"{LABEL}(?:\.{LABEL})*\.?", re.I | re.ASCII)
QUERY = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+: query\[([^\]]+)\] (\S+) from (\S+)$")
LOG_BYTES = 512 * 1024


def ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def read_text(path, warnings, source):
    try:
        return path.read_text(errors="replace")
    except OSError:
        warnings.append(f"{source} unavailable.")
        return ""


def recent_queries(path, now, warnings):
    try:
        with path.open("rb") as stream:
            size = stream.seek(0, 2)
            stream.seek(max(0, size - LOG_BYTES))
            if size > LOG_BYTES:
                stream.seek(size - LOG_BYTES - 1)
                if stream.read(1) != b"\n":
                    stream.readline(LOG_BYTES)
            lines = stream.read(LOG_BYTES).decode(errors="replace").splitlines()
    except OSError:
        warnings.append("DNS query log unavailable.")
        return []
    queries = []
    covers_window = False
    for line in reversed(lines):
        stamp = re.match(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) ", line)
        if not stamp:
            continue
        try:
            when = datetime.strptime(f"{now.year} {stamp[1]}", "%Y %b %d %H:%M:%S")
            if when.month == 12 and now.month == 1:
                when = when.replace(year=now.year - 1)
            if when <= now - timedelta(minutes=15):
                covers_window = True
            match = QUERY.fullmatch(line)
            if not match:
                continue
            _, kind, name, client = match.groups()
            if "%" in client:
                continue
            client = str(ipaddress.ip_address(client))
        except ValueError:
            continue
        if timedelta(0) <= now - when <= timedelta(minutes=15):
            queries.append((when.strftime("%H:%M:%S"), client, kind, name))
    if not covers_window and (size > LOG_BYTES or any(path.parent.glob(path.name + ".*"))):
        warnings.append("Earlier queries may be missing.")
    return queries


def lookup(name, server, record="A"):
    """Ask the gateway's own DNS listener. Keep NXDOMAIN separate from DNS failure."""
    if len(name) > 253 or not HOST.fullmatch(name):
        return "Invalid hostname", []
    try:
        response = subprocess.run(
            ["dig", "@" + server, "+time=2", "+tries=1", "+noall", "+comments", "+answer",
             "-q", name.rstrip(".") + ".", "-t", record],
            capture_output=True, text=True, timeout=4, check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return "DNS lookup unavailable", []
    status = re.search(r"status: (\w+),", response)
    if not status or status[1] != "NOERROR":
        return ("Name not found" if status and status[1] == "NXDOMAIN" else "DNS lookup failed"), []
    answers = []
    for line in response.splitlines():
        fields = line.split()
        if len(fields) != 5 or fields[2:4] != ["IN", record]:
            continue
        value = fields[4].rstrip(".")
        if (record == "A" and ipv4(value)) or (record == "PTR" and HOST.fullmatch(value)):
            answers.append(value)
    return ("Answered" if answers else "No matching DNS record"), answers


def configured_hosts(conf, warnings):
    devices = {}
    dns_records = {}
    for line in read_text(conf, warnings, "Reservation configuration").splitlines():
        if line.startswith("host-record="):
            parts = line.removeprefix("host-record=").split(",")
            if len(parts) == 2 and HOST.fullmatch(parts[0]) and ipv4(parts[1]):
                dns_records[parts[0]] = parts[1]
        if line.startswith("dhcp-host="):
            parts = line.removeprefix("dhcp-host=").split(",")
            if len(parts) in (2, 3) and MAC.fullmatch(parts[0]):
                devices[parts[0].lower()] = (parts[-1], ipv4(parts[1]) if len(parts) == 3 else None)
    return devices, dns_records


def current_leases(leases, now, warnings):
    current = {}
    for line in read_text(leases, warnings, "Lease file").splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        expiry, mac, addr, host = fields[:4]
        if not MAC.fullmatch(mac) or not ipv4(addr):
            continue
        try:
            end = datetime.fromtimestamp(int(expiry)) if int(expiry) else None
        except (ValueError, OverflowError, OSError):
            continue
        if end is None or end > now:
            current[mac.lower()] = (addr, host, end.strftime("%Y-%m-%d %H:%M:%S") if end else "No expiry")
    return current

def notices(warnings):
    return "".join(f'<p class="banner">{escape(w)}</p>' for w in warnings)


def dns_tabs(active):
    links = []
    for label, url in (("Host Overrides", "/dns"), ("Recent Queries", "/dns/queries")):
        state = ' aria-current="page"' if active == label else ""
        links.append(f'<a href="{url}"{state}>{label}</a>')
    return '<div class="dns-tabs" aria-label="DNS views">' + "".join(links) + '</div>'


def render_network(conf, leases, network, pool, server, hostname=None, now=None):
    warnings = []
    now = now or datetime.now()
    devices, records = configured_hosts(conf, warnings)
    current = current_leases(leases, now, warnings)
    rows = []
    for mac in sorted(devices.keys() | current.keys()):
        configured, fixed = devices.get(mac, ("", None))
        addr, reported, expiry = current.get(mac, (None, "", "—"))
        name = configured or (reported if reported != "*" else "")
        link = "—"
        if addr:
            link = f'<a href="/activity/dns/{escape(addr)}">{escape(addr)}</a>'
            if fixed and addr == fixed:
                link += '<div class="sub">Fixed</div>'
            elif fixed:
                link += '<div class="sub">Differs from the fixed address</div>'
            else:
                link += '<div class="sub">Temporary</div>'
        fixed_link = f'<a href="/activity/dns/{escape(fixed)}">{escape(fixed)}</a>' if fixed else "—"
        rows.append(f'<tr><td>{escape(name or "—")}</td><td>{escape(mac)}</td><td>{fixed_link}</td>'
                    f'<td>{link}</td><td>{escape(expiry)}</td></tr>')
    sub = (f"Addresses handed out: {pool[0]} to {pool[1]}" if pool else "Addresses are not handed out")
    name_rows = []
    for name, addr in sorted(records.items()):
        answer = "—"
        if hostname == name:
            status, addresses = lookup(name, server)
            answer = escape(", ".join(addresses) or status)
            if addresses and set(addresses) != {addr}:
                answer += " (differs from configured IP)"
            answer += escape(now.strftime(" · %H:%M:%S"))
        name_rows.append(f'<tr><td>{escape(name)}</td><td><a href="/activity/dns/{escape(addr)}">{escape(addr)}</a></td>'
                         f'<td>{answer}</td><td><a href="/network/lookup/{escape(name)}">Look it up</a></td></tr>')
    return (notices(warnings)
            + '<section class="card"><div class="head"><h2>Devices</h2></div>'
            + f'<p class="sub">{escape(sub)}</p>'
            + '<table><tr><th>Name</th><th>Hardware address</th><th>Fixed address</th>'
              '<th>Current address</th><th>Address kept until</th></tr>'
            + "".join(rows) + '</table>' + ('' if rows else '<p>No fixed addresses or current devices.</p>')
            + '</section>'
            + '<section class="card"><div class="head"><h2>Local names</h2></div>'
              '<table><tr><th>Name</th><th>Points to</th><th>Look-up result</th><th></th></tr>'
            + "".join(name_rows) + '</table>' + ('' if name_rows else '<p>No local names.</p>') + '</section>')


def render_queries(conf, leases, log, server, selected="", hostname="", reverse=False, now=None):
    warnings = []
    now = now or datetime.now()
    queries = recent_queries(log, now, warnings)
    clients = {q[1] for q in queries}
    detail = ""
    if selected:
        selected = str(ipaddress.ip_address(selected))
        devices, records = configured_hosts(conf, warnings)
        current = current_leases(leases, now, warnings)
        names = {name: "reservation" for name, ip in devices.values() if ip == selected}
        names.update({name: "lease" for ip, name, _ in current.values() if ip == selected})
        names.update({name: "static DNS record" for name, ip in records.items() if ip == selected})
        for name, expected in names.items():
            if not HOST.fullmatch(name) or len(name) > 253:
                continue
            detail += f'<p><a href="/dns/queries/{selected}/lookup/{name}">Check DNS for {name}</a>'
            if hostname == name:
                result, answers = lookup(name, server)
                if answers:
                    result = ("Matches " if set(answers) == {selected} else "Differs from ") + expected
                detail += " — " + escape(", ".join(answers + [result]))
            detail += "</p>"
        if not detail and selected in clients:
            detail = f'<p><a href="/dns/queries/{selected}/reverse">Look up hostname by IP</a></p>'
            if reverse:
                result, answers = lookup(ipaddress.ip_address(selected).reverse_pointer, server, "PTR")
                detail += "<p>" + escape(", ".join(answers or [result])) + "</p>"
    filters = '<a href="/dns/queries">All clients</a>' + "".join(
        f' · <a href="/dns/queries/{addr}">{addr}</a>' for addr in sorted(clients | ({selected} if selected else set())))
    filtered = (q for q in queries if not selected or q[1] == selected)
    rows = "".join(f'<tr><td>{stamp}</td><td><a href="/dns/queries/{client}">{client}</a></td>'
                   f'<td>{escape(name)}</td><td>{escape(kind)}</td></tr>'
                   for stamp, client, kind, name in islice(filtered, 100))
    return (dns_tabs("Recent Queries") + notices(warnings) + '<section class="card"><div class="head">'
            '<h2>Recent Queries</h2></div><details><summary>Client IP · '
            + (selected or "All clients") + '</summary><p>' + filters + '</p></details>'
            + detail + '<p>Up to 100 queries from the last 15 minutes.</p>'
            + '<table><tr><th>Time</th><th>Client IP</th><th>Hostname requested</th><th>Type</th></tr>'
            + rows + '</table>' + ('' if rows else '<p>No matching queries.</p>') + '</section>')
