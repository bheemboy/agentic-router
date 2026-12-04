"""fw-agent command-line tool.

  fw-agent "allow NTP to ntp.global.net"     plain-English change (asks before applying)
  fw-agent proposals                         changes waiting for approval (e.g. from chat)
  fw-agent approve <proposal-id>             review and apply one of them
  fw-agent status | rules | history
  fw-agent undo <change-id> [--force]        (refuses if later changes touched the same rules)
  fw-agent init                              switch the firewall on (or reload it after editing config.yaml)
  fw-agent off                               switch the firewall and routing off
  fw-agent repair                            re-apply the current rules after a failed rollback
  fw-agent web | mcp                         run the status page / the MCP server
  fw-agent hash-password                     make a password hash for config.yaml
  fw-agent --dry-run ...                     work on a throwaway copy; nothing on the system changes
"""
from __future__ import annotations

import argparse
import atexit
import getpass
import ipaddress
import json
import os
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path

from .config import DEFAULT_CONFIG_PATH, ConfigError, load_config
from .engine import ACTIVE_PATHS, Engine, EngineError, System
from .policy import PolicyError, Store

COMMANDS = {"do", "status", "rules", "history", "undo", "init", "off", "web", "mcp", "hash-password",
            "_watchdog", "confirm", "show-config", "approve", "proposals", "discard", "boot", "repair",
            "refresh", "reset"}
# Commands that may first clean up an expired, unconfirmed change.
RECOVER_FIRST = {"do", "status", "rules", "history", "undo", "init", "confirm", "approve", "proposals",
                 "repair", "refresh", "off", "reset"}
EXIT_NOT_CONFIGURED = 78  # the status-page service does not restart on this


def make_engine(args) -> Engine:
    cfg_path = Path(args.config)
    config = load_config(cfg_path)
    if args.dry_run:
        # Never touch the real files, state or boot marker: work on a throwaway copy.
        sandbox = Path(tempfile.mkdtemp(prefix="fwagent-dryrun-"))
        real_state = Path(config.state_dir)
        for name in ("policy.json", "history.jsonl"):
            try:
                if (real_state / name).exists():
                    shutil.copy2(real_state / name, sandbox / name)
            except PermissionError:
                pass
        # The saved rule sets get a copy of their own, outside the sandbox state folder (which a
        # reset empties), so a dry run can save and delete sets without touching the real ones.
        # Nothing of the real sets is worth keeping in it, so it is removed when the run ends.
        sets_copy = Path(tempfile.mkdtemp(prefix="fwagent-dryrun-sets-"))
        atexit.register(shutil.rmtree, sets_copy, ignore_errors=True)
        try:
            shutil.copytree(Path(config.sets_dir), sets_copy, dirs_exist_ok=True)
        except OSError:  # unreadable or missing: the dry run starts with no saved sets
            pass
        config.sets_dir = sets_copy
        config.state_dir = sandbox
        config.nft_path = sandbox / "fwagent.nft"
        config.dnsmasq_path = sandbox / "dnsmasq.d" / "fwagent.conf"
        print(f"(dry run: working in {sandbox}; nothing on the system is changed)", file=sys.stderr)
    bound = getattr(args, "state_dir", None)
    if bound and not args.dry_run:
        config.state_dir = Path(bound)
    engine = Engine(config, store=Store(config.state_dir), system=System(dry_run=args.dry_run), config_path=cfg_path)
    engine._state_dir_override = bool(bound)
    if args.dry_run:
        engine.dns_log = Path(config.state_dir) / "fwagent-dns.log"  # `reset` empties the log: never the real one
    return engine


def print_proposal(prop: dict) -> None:
    print(f"\nProposed change: {prop['summary']}   (proposal {prop['id']}, via {prop.get('via', '?')})")
    for w in prop["warnings"]:  # warnings first, so nothing can push them out of sight
        print(f"\n  ! WARNING: {w}")
    print()
    for line in prop["diff"]:
        for part in line.splitlines():
            print("  " + part)
    print()


def ask(question: str, default_yes: bool = False) -> bool:
    suffix = " [Y/n] " if default_yes else " [y/N] "
    try:
        ans = input(question + suffix).strip().lower()
    except EOFError:
        return False
    return (ans in ("y", "yes")) or (default_yes and ans == "")


def ask_word(question: str, word: str) -> bool:
    """A question that needs the whole word typed: pressing Enter is never a yes."""
    try:
        return input(f'{question} Type "{word}" to go ahead: ').strip().lower() == word
    except EOFError:
        return False


def print_notes(engine: Engine) -> None:
    for n in engine.notes:
        print(f"Note: {n}", file=sys.stderr)
    engine.notes.clear()


def apply_interactive(engine: Engine, prop: dict, yes: bool) -> int:
    if prop["diff"] == ["(no change)"]:
        print("Nothing to change.")
        return 0
    if not yes and not ask("Apply this change?"):
        print("Not applied.")
        return 1
    entry = engine.apply(prop["id"], approved_by=getpass.getuser(), rollback=not engine.sys.dry_run,
                         side=session_side(engine))
    print_notes(engine)
    if engine.sys.dry_run:
        print(f"Dry run: generated files are in {engine.config.state_dir}; nothing on the system was changed.")
        return 0
    secs = engine.config.rollback_seconds
    print(f"Applied (change {entry['id']}). It will be undone automatically in {secs}s unless you confirm.")
    print("Check that things still work (open a web page on a LAN device) before answering.")
    if ask("Keep the change?", default_yes=False):
        engine.confirm(entry["id"])
        print("Kept.")
        return 0
    engine.rollback(entry["id"], reason="declined by user")
    print("Rolled back.")
    return 1


def approve_proposal(engine: Engine, prop: dict, yes: bool) -> int:
    """`fw-agent approve`: route by kind. A change is applied and confirmed; a rule-set save or
    delete is carried out after the same typed yes; a switch is made on the status page only."""
    kind = prop.get("kind", "change")
    if kind == "switch":
        print("That is a rule-set switch. Switches are made on the status page, not from the command line.")
        return 1
    if kind not in Engine.SET_KINDS:
        return apply_interactive(engine, prop, yes)
    if not yes and not ask("Apply this change?"):
        print("Not applied.")
        return 1
    entry = engine.approve_set_change(prop["id"], getpass.getuser(), origin="human")
    name = prop["set"]["name"]
    print(f'Saved the rule set "{name}". The live rules did not change.' if entry["status"] == "saved"
          else f'Deleted the rule set "{name}". The live rules did not change.')
    return 0


def cmd_do(engine: Engine, text: str, yes: bool) -> int:
    from .nl import translate
    try:
        result = translate(text, engine.config, engine.policy())
        question, ops = result.get("question"), result.get("ops")
        summary = result.get("summary", text)
    except (PolicyError, EngineError):
        raise
    except Exception as e:  # network, API key, model name, unexpected reply shape
        raise RuntimeError(f"could not get a change from the AI service ({type(e).__name__}): {e}") from e
    if question and not ops:
        print(f"Question: {question}")
        return 2
    prop = engine.propose(ops, summary, command=text, via="cli")
    print_proposal(prop)
    return apply_interactive(engine, prop, yes)


def wan_admin_lines(wa: dict, init_pending: bool = False) -> list[str]:
    """Status lines about admin access from the WAN port; nothing when it is off. The tunnel lines
    are left out while a switch-on is waiting: the old record may no longer be what runs (rule 42)."""
    out = []
    parts = ([f"SSH with a key from {wa['ssh_sources']}"] if wa.get("ssh_sources") else []) \
        + (["status page"] if wa.get("status_page") else [])
    if parts:
        out.append(f"Admin access from the WAN side: {'; '.join(parts)}\n")
    if wa.get("ssh_problem"):
        out.append(f"!! SSH from the WAN side is open, but: {wa['ssh_problem']}\n")
    if wa.get("tunnel_account") and not init_pending:
        out.append(f"SSH tunnels: the account {wa['tunnel_account']} can reach any device on the LAN, nothing else\n")
    if wa.get("tunnel_problem") and not init_pending:
        out.append(f"!! SSH tunnels: {wa['tunnel_problem']}\n")
    if wa.get("config_differs"):
        out.append("! config.yaml has different admin settings that are not in force yet; run: fw-agent init\n")
    return out


def page_lines(st: dict, cfg) -> list[str]:
    """Where the status page is, and the certificate fingerprint to compare on first visit."""
    page = st.get("page") or {}
    mode = "view-only, except rule sets" if getattr(cfg, "status_page_can_switch_sets", False) is True else "view-only"
    out = [f"Status page: {page.get('scheme', 'http')}://{cfg.lan_ip}:{cfg.web_port}/ ({mode})"]
    if page.get("fingerprint"):
        out.append(f"  its certificate fingerprint (SHA-256): {page['fingerprint']}")
    return out


def rule_set_lines(rs: dict) -> list[str]:
    """The saved rule sets: which one is in force, the names, and files that were left out."""
    names = {x["id"]: x["name"] for x in rs.get("sets", [])}
    now = names.get(rs.get("in_force"), "Unsaved changes") if rs.get("in_force") else "Unsaved changes"
    out = [f"Rule sets: {now}"]
    saved = [x["name"] + (" (save again first)" if x.get("needs_saving_again") else "") for x in rs.get("sets", [])]
    if saved:
        out.append("  Saved: " + ", ".join(saved))
    out += [f"  ! {p}" for p in rs.get("problems", [])]
    return out


def cmd_status(engine: Engine, as_json: bool) -> int:
    st = engine.status()
    if as_json:
        print(json.dumps(st, indent=2, default=str))
        return 0
    print(f"WAN {st['wan']['name']}: {st['wan']['state']} {' '.join(st['wan']['addresses'])}")
    print(f"LAN {st['lan']['name']}: {st['lan']['state']} {st['lan_address']}  ({st['devices_seen']} devices with leases)")
    if st["reset_unfinished"]:
        print("!! Reset NOT finished: the firewall is off, and some of its records are deleted. Run: fw-agent reset\n")
    elif st["off_unfinished"]:
        print("!! Switch-off NOT finished: routing is stopped, but the firewall rules may still be loaded. Run: fw-agent off\n")
    elif not st["activated"]:
        print("The firewall is OFF (not switched on yet). Run: fw-agent init\n")
    elif not st["table_loaded"]:
        print("!! The firewall is switched on but its rules are NOT loaded right now. Run: fw-agent init\n")
    else:
        print("Default: block everything not allowed below.\n")
    for line in wan_admin_lines(st.get("wan_admin") or {}, bool(st.get("init_pending"))):
        print(line)
    for line in page_lines(st, engine.config):
        print(line)
    print()
    for line in rule_set_lines(st.get("rule_sets") or {}):
        print(line)
    print()
    for r in st["rules"]:
        print(f"  [{r['id']}] {r['plain']}  ({r['learned_ips']} IPs learned)")
    if not st["rules"]:
        print("  (no allow rules)")
    for e in st["needs_repair"]:
        print(f"\n!! Change {e['id']} could not be fully undone on the running system ({e.get('rollback_error')}). Run: fw-agent repair")
    if st["pending"]:
        print(f"\n! Change {st['pending']['id']} is waiting for confirmation (fw-agent confirm {st['pending']['id']})")
    for p in st["proposals"]:
        print(f"\n? Waiting for approval: {p['summary']}  (fw-agent approve {p['id']})")
    if st["recent_blocks"]:
        print("\nMost blocked, last hour:")
        for b in st["recent_blocks"][:5]:
            print(f"  {b['count']:>6}  {b['device']} -> {b['destination']}")
    return 0


def cmd_history(engine: Engine) -> int:
    for e in reversed(engine.store.history()[-20:]):
        print(f"{e['id']}  {e.get('time', '?')}  {e['status']:<15} {e.get('summary', '')}  (via {e.get('via', '?')})")
    return 0


def _ssh_connection_value() -> str | None:
    """This SSH session's SSH_CONNECTION ("client port server port"), if any. sudo drops the
    variable, so the parent processes' environments are checked as well."""
    val = os.environ.get("SSH_CONNECTION")
    pid = os.getpid()
    for _ in range(15):
        if val:
            break
        try:
            for item in Path(f"/proc/{pid}/environ").read_bytes().split(b"\0"):
                if item.startswith(b"SSH_CONNECTION="):
                    val = item[len(b"SSH_CONNECTION="):].decode("ascii", "replace")
            pid = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
        if pid <= 1:
            break
    return val or None


def ssh_client_ip() -> str | None:
    """The address this SSH session comes from, if any."""
    val = _ssh_connection_value()
    return val.split()[0] if val and val.split() else None


def ssh_connection() -> tuple[str, int, str, int] | None:
    """(client address, client port, gateway address, gateway port) of this SSH session, or None
    when there is none or it can't be read properly."""
    parts = (_ssh_connection_value() or "").split()
    try:
        if len(parts) != 4:
            return None
        client, server = str(ipaddress.ip_address(parts[0])), str(ipaddress.ip_address(parts[2]))
        cport, sport = int(parts[1]), int(parts[3])
    except ValueError:
        return None
    if not (0 < cport < 65536 and 0 < sport < 65536):
        return None
    return client, cport, server, sport


def session_side(engine: Engine) -> str:
    """Which side of the gateway this SSH session came in on: "lan" or "wan", by the network port
    its client is reached through (not the address it connected to: a LAN client can connect to
    the gateway's WAN address). "unknown" when it isn't an SSH session or that can't be told."""
    conn = ssh_connection()
    if conn is None:
        return "unknown"
    raw = engine.sys.run(["ip", "-j", "route", "get", conn[0]], check=False, mutating=False)
    try:
        dev = json.loads(raw or "[]")[0].get("dev")
    except (json.JSONDecodeError, IndexError, AttributeError):
        return "unknown"
    return {engine.config.lan_if: "lan", engine.config.wan_if: "wan"}.get(dev, "unknown")


def _wan_session_problem(engine: Engine, conn: tuple[str, int, str, int] | None) -> str | None:
    """Why this session would be cut off once the firewall is on with WAN SSH, or None if the
    WAN rule covers it."""
    cfg = engine.config
    if conn is None:
        return "this session's connection details could not be read, so it is not certain that it would stay allowed"
    client, _, server, port = conn
    addr = ipaddress.ip_address(client)
    nets = [ipaddress.ip_network(n) for n in cfg.wan_sources or []]
    if not any(n.version == addr.version and addr in n for n in nets):
        return f"your address {client} is not listed in admin.wan_sources ({cfg.wan_sources_plain})"
    if server == cfg.lan_ip:
        return f"you are connected to the LAN address {server}, which is never accepted on the WAN port"
    if port not in cfg.admin_tcp_ports:
        return f"you are connected to port {port}, which is not one of admin.tcp_ports {sorted(cfg.admin_tcp_ports)}"
    return None


def admin_path_problem(engine: Engine, client_ip: str | None, conn: tuple[str, int, str, int] | None = None) -> str | None:
    """Why switching on from this session would lock the admin out, or None if it looks fine."""
    if not client_ip:
        return None  # console or unknown: nothing to check
    raw = engine.sys.run(["ip", "-j", "route", "get", client_ip], check=False, mutating=False)
    try:
        dev = json.loads(raw or "[]")[0].get("dev")
    except (json.JSONDecodeError, IndexError, AttributeError):
        return None
    cfg = engine.config
    if dev and dev != cfg.lan_if:
        if dev == cfg.wan_if and cfg.wan_sources is not None:
            # SSH from the WAN port is switched on: this session may stay, if the rule covers it.
            why = _wan_session_problem(engine, conn)
            if why is None:
                return None
            return (f"you are connected from {client_ip} through the WAN port {dev}, and SSH from that side is "
                    f"switched on, but {why}. You would be locked out as soon as this session ends. Fix "
                    "config.yaml, or connect from the LAN side or the console, and run this again.")
        return (f"you are connected from {client_ip}, which reaches this gateway through {dev}, not the LAN "
                f"port {engine.config.lan_if}. Once the firewall is on, admin access only works from the LAN "
                "port, so you would be locked out as soon as this session ends. Connect from a computer "
                "plugged into the LAN side (or use the console) and run this again.")
    return None


def cmd_init(engine: Engine, args) -> int:
    """Switch the firewall on (or reload it). Undone automatically unless confirmed."""
    cfg = engine.config
    secs = cfg.rollback_seconds
    if not engine.sys.dry_run and not getattr(args, "force", False):
        problem = admin_path_problem(engine, ssh_client_ip(), ssh_connection())
        if problem:
            raise EngineError(problem + " (To override: fw-agent init --force)")
    via_wan = session_side(engine) == "wan" and cfg.wan_sources is not None
    print("Activating the firewall (default: block everything not allowed).")
    print(f"Admin access (ports {cfg.admin_tcp_ports} and the status page) will work only from the LAN port {cfg.lan_if}"
          + (f", and by SSH key from the WAN port {cfg.wan_if} ({cfg.wan_sources_plain})." if cfg.wan_sources is not None else "."))
    kind, nonce = engine.activate_initial()  # all checks happen before any marker or live change
    print_notes(engine)
    if engine.sys.dry_run:
        print(f"Dry run: generated files are in {engine.config.state_dir}; nothing was activated.")
        return 0
    engine._start_watchdog("init", nonce)
    what = "The firewall is on" if kind == "first" else "The firewall was reloaded with the current config.yaml"
    print(f"\n{what}. It will be undone automatically in {secs} seconds unless you confirm.")
    if via_wan:
        # A working status page says nothing about SSH, so only a new SSH login counts here.
        print("Before answering, test with a NEW connection:")
        print("  open a second SSH connection to this gateway the same way you are connected now")
    else:
        print("Before answering, test from a computer on the LAN side with a NEW connection:")
        print(f"  ssh to {cfg.lan_ip} in a second window, or open {engine.page_scheme()}://{cfg.lan_ip}:{cfg.web_port}/")
    print("(This session staying open proves nothing: connections that were already open keep working.)")
    if ask_word("Did the new connection work?", "yes"):
        if engine.confirm_initial(nonce=nonce):
            print("Confirmed. The firewall stays on and is loaded at every boot.")
            return 0
        print("Too late: this attempt was already undone, so nothing was confirmed. Run fw-agent init again.")
        return 1
    engine.deactivate_initial(nonce=nonce)
    print("Undone." if kind == "reload" else "Switched off again.")
    return 1


RESET_WARNING = """\
This switches the firewall off and deletes everything Agentic Router has recorded on this gateway:
  - all allow rules, DHCP reservations, local DNS names and port forwards
  - the history of changes, backups and waiting proposals
  - the DNS lookup log
LAN devices lose internet access, and get no addresses from this gateway until it is switched on again.
Kept: config.yaml, the status page's certificate and password, the API key. This cannot be undone."""


def cmd_reset(engine: Engine) -> int:
    """Put the gateway back to how a new install leaves it. Always asks; there is no way to skip it."""
    if engine.pending_change() or engine._init_marker() is not None:
        # Said before the question, so nobody types the word only to be turned away.
        print("A change is waiting for confirmation; finish that first. Nothing was changed.")
        return 1
    print(RESET_WARNING)
    if not ask_word("Reset this gateway?", "reset"):
        print("Nothing was changed.")
        return 1
    engine.reset()
    if engine.sys.dry_run:
        print("Dry run: the reset was rehearsed on a throwaway copy; nothing on this gateway was changed.")
    else:
        print("Reset: the firewall is off and its records are deleted. Switch it on with: fw-agent init")
    return 0


def cmd_boot(args) -> int:
    """Boot service. The unit has already loaded the rules file directly (ExecStartPre), so even
    if this fails the gateway is not left without rules."""
    engine = None
    try:
        engine = make_engine(args)
        for change_id in engine.boot_recover():
            print(f"{change_id}: was not confirmed before the restart, so it has been undone.")
        return 0
    except Exception as e:
        print(f"Error during boot recovery: {e}", file=sys.stderr)
        try:  # last resort: make sure the rules on disk are loaded
            sysm = engine.sys if engine else System()
            state = Path(engine.config.state_dir) if engine else Path("/var/lib/fwagent")
            nft = Path(engine.config.nft_path) if engine else Path("/etc/fwagent/fwagent.nft")
            try:  # the rules file the firewall was switched on with, whatever config.yaml names now
                nft = Path(json.loads((state / ACTIVE_PATHS).read_text())["nft"])
            except (OSError, ValueError, KeyError, TypeError):
                pass
            # (never when a switch-off is on record: that decision outlives a reboot)
            if (state / "init-confirmed").exists() and not (state / "off-pending").exists() and nft.exists():
                sysm.run(["nft", "-f", str(nft)], check=False)
        except Exception:
            pass
        return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fw-agent", description="Agentic Router: chat-managed firewall for a Linux gateway")
    p.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    p.add_argument("--dry-run", action="store_true", help="work on a throwaway copy; change nothing on the system")
    p.add_argument("--state-dir", default=None, help=argparse.SUPPRESS)  # used by the rollback timer
    sub = p.add_subparsers(dest="cmd")
    d = sub.add_parser("do", help="plain-English change")
    d.add_argument("text", nargs="+")
    d.add_argument("-y", "--yes", action="store_true", help="apply without asking (still auto-rolls back)")
    s = sub.add_parser("status")
    s.add_argument("--json", action="store_true")
    sub.add_parser("rules")
    sub.add_parser("history")
    sub.add_parser("proposals", help="changes waiting for approval")
    a = sub.add_parser("approve", help="review and apply a waiting proposal")
    a.add_argument("proposal_id")
    a.add_argument("-y", "--yes", action="store_true")
    x = sub.add_parser("discard", help="throw away a waiting proposal")
    x.add_argument("proposal_id")
    u = sub.add_parser("undo")
    u.add_argument("change_id")
    u.add_argument("-y", "--yes", action="store_true")
    u.add_argument("--force", action="store_true", help="undo even if later changes touched the same rules")
    sub.add_parser("repair", help="re-apply the current rules after a failed rollback")
    c = sub.add_parser("confirm", help="keep an applied change, if a new SSH login shows admin access still works")
    c.add_argument("change_id")
    i = sub.add_parser("init", help="switch the firewall on, or reload it after editing config.yaml")
    i.add_argument("--force", action="store_true", help="skip the check that you are connected from the LAN side")
    sub.add_parser("off", help="switch the firewall and routing off")
    sub.add_parser("reset", help="switch off and delete all rules, records and history (as newly installed)")
    sub.add_parser("boot", help="(boot service) drop unconfirmed changes, load the rules")
    sub.add_parser("refresh", help="(hourly timer) keep recently used addresses, prune old files")
    sub.add_parser("web")
    sub.add_parser("mcp")
    sub.add_parser("hash-password")
    sub.add_parser("show-config", help="print the generated nftables and dnsmasq config")
    w = sub.add_parser("_watchdog")
    w.add_argument("change_id")
    w.add_argument("seconds", type=int)
    w.add_argument("nonce", nargs="?", default=None)
    return p


def normalize_argv(argv: list[str]) -> list[str]:
    """Free text without a subcommand means "do"."""
    argv = list(argv)
    i = 0
    while i < len(argv):
        if argv[i] in ("--config", "--state-dir"):
            i += 2
            continue
        if not argv[i].startswith("-"):
            if argv[i] not in COMMANDS:
                argv.insert(i, "do")
            break
        i += 1
    return argv


def main(argv: list[str] | None = None) -> int:
    p = build_parser()
    args = p.parse_args(normalize_argv(sys.argv[1:] if argv is None else argv))
    try:
        if args.cmd == "hash-password":
            from .web import hash_password
            pw = getpass.getpass("New status-page password: ")
            if len(pw) < 8:
                print("Use at least 8 characters: this password lets people see what your firewall allows.")
                return 1
            if pw != getpass.getpass("Again: "):
                print("Passwords don't match.")
                return 1
            print(f"web_password_hash: \"{hash_password(pw)}\"")
            return 0
        if args.cmd is None:
            p.print_help()
            return 0
        if args.cmd == "boot":
            return cmd_boot(args)
        engine = make_engine(args)
        # `fw-agent off` run again to finish an unfinished switch-off must not ask a second time,
        # even if the recovery pass below manages to finish it first.
        resuming_off = args.cmd == "off" and engine.off_unfinished()
        if args.cmd in RECOVER_FIRST and not engine.sys.dry_run:
            for change_id in engine.recover_expired():
                if change_id == "reloaded":
                    print("Note: the firewall rules were missing from the running system and have been loaded again.", file=sys.stderr)
                else:
                    print(f"Note: {change_id} was never confirmed and has been undone.", file=sys.stderr)
        if args.cmd == "do":
            return cmd_do(engine, " ".join(args.text), args.yes)
        if args.cmd == "status":
            return cmd_status(engine, args.json)
        if args.cmd == "rules":
            print("\n".join(engine.rules_text()))
            return 0
        if args.cmd == "history":
            return cmd_history(engine)
        if args.cmd == "proposals":
            props = engine.open_proposals()
            for pr in props:
                print_proposal(pr)
            if not props:
                print("Nothing waiting for approval.")
            return 0
        if args.cmd == "approve":
            prop = engine.store.load_proposal(args.proposal_id)
            print_proposal(prop)
            return approve_proposal(engine, prop, args.yes)
        if args.cmd == "discard":
            engine.discard(args.proposal_id)
            print("Discarded.")
            return 0
        if args.cmd == "undo":
            prop = engine.propose_undo(args.change_id, force=args.force)
            print_proposal(prop)
            return apply_interactive(engine, prop, args.yes)
        if args.cmd == "repair":
            was_on = engine.is_activated()
            ids = engine.repair()
            if not ids:
                print("Nothing needs repair; nothing was changed.")
            elif was_on:
                print(f"Current rules re-applied. Repaired: {', '.join(ids)}")
            else:
                print(f"Record settled ({', '.join(ids)}). The firewall is still off; switch it on with: fw-agent init")
            return 0
        if args.cmd == "confirm":
            if engine.sys.dry_run:
                print("Dry run: nothing on the system was checked, and no real change was kept.")
                return 0
            # The way an agent keeps a change: it is kept only if the lockout test passes.
            kept = engine.confirm(args.change_id, lockout_test=True)
            print("Kept: admin access still works." if kept == "kept" else "This change was already kept.")
            return 0
        if args.cmd == "init":
            return cmd_init(engine, args)
        if args.cmd == "off":
            print("This removes the firewall rules and stops routing: LAN devices lose internet access,")
            print("and this machine is no longer protected by fwagent. Your rules and history are kept.")
            if not (resuming_off or engine.off_unfinished()) and not ask_word("Switch the firewall off?", "off"):
                print("Left on.")
                return 1
            engine.switch_off()
            print("Off: routing is stopped and the rules are removed. Switch it on again with: fw-agent init")
            return 0
        if args.cmd == "reset":
            return cmd_reset(engine)
        if args.cmd == "refresh":
            n = engine.refresh_sets()
            print(f"{n} recently used addresses kept.")
            return 0
        if args.cmd == "show-config":
            from .compiler import compile_dnsmasq, compile_nft
            print(compile_nft(engine.policy(), engine.config))
            print(compile_dnsmasq(engine.policy(), engine.config))
            print_notes(engine)  # e.g. the account for SSH tunnels is not on this machine
            return 0
        if args.cmd == "web":
            if engine.sys.dry_run:
                # A dry run changes no files, but a listener is real: it would serve the page on
                # the gateway's address, without HTTPS, accepting the real login.
                print("The status page can't be started in a dry run. Use: systemctl restart fwagent-web", file=sys.stderr)
                return 2
            if not engine.config.web_password_hash:
                print("Set admin.web_password_hash in config.yaml first (run: fw-agent hash-password), "
                      "then: systemctl restart fwagent-web", file=sys.stderr)
                return EXIT_NOT_CONFIGURED
            from .web import serve
            serve(engine)
            return 0
        if args.cmd == "mcp":
            from .mcp_server import run
            run(engine, side=session_side(engine))
            return 0
        if args.cmd == "_watchdog":
            time.sleep(args.seconds)
            if args.change_id == "init":
                engine.deactivate_initial(nonce=args.nonce)
            else:
                engine.watchdog(args.change_id, 0)
            return 0
    except (PolicyError, EngineError, ConfigError, RuntimeError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # never show a raw traceback unless asked
        if os.environ.get("FWAGENT_DEBUG"):
            traceback.print_exc()
        print(f"Error: unexpected problem ({type(e).__name__}): {e}\n(Set FWAGENT_DEBUG=1 for details.)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
