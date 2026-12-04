"""MCP server: lets an agent (Claude in chat, Claude Code, Codex) manage the firewall through
safe, structured tools.

Run on the gateway over SSH from the agent's MCP config, e.g.
  "command": "ssh", "args": ["-T", "admin@192.168.10.1", "sudo", "/usr/local/bin/fw-agent", "mcp"]

Approval: by default the agent can only PROPOSE. A person applies the proposal on the gateway
with `fw-agent approve <id>`. Setting `chat_can_apply: true` in config.yaml (which the AI cannot
edit) additionally exposes an apply tool that relies on the agent really asking the person first.

Keeping a change: there is no confirm tool here, because this server runs inside the SSH
connection that applied the change, and a connection that was already open proves nothing. The
agent logs in again and runs `fw-agent confirm <id>`; the gateway keeps the change once it has
seen that new login come through the firewall (the lockout test in Engine.confirm).
"""
from __future__ import annotations

import json

from .engine import Engine, EngineError
from .lan_view import lookup
from .nl import system_prompt
from .policy import PolicyError
from .services import describe_services


MAX_OPEN_CHAT_PROPOSALS = 10


def run(engine: Engine, side: str = "unknown") -> None:
    """`side` is where this server's SSH session came in ("lan", "wan" or "unknown")."""
    try:  # mcp 2.x
        from mcp.server.mcpserver import MCPServer as FastMCP
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP

    cfg = engine.config
    approve_base = f"{engine.page_scheme()}://{cfg.lan_ip}:{cfg.web_port}/proposal/"

    if cfg.chat_can_apply:
        workflow = """
Workflow:
1. Call get_status. 2. Call propose_change with structured ops.
3. Show the user the plain-English diff and warnings and ask them to approve.
4. Only after the user says yes, call apply_change.
5. The change is not kept yet. Log in to the gateway again over SSH (a brand-new login, not this
   connection) and run the command apply_change gives you: `sudo fw-agent confirm <change id>`.
   The gateway keeps the change once it has seen that new login come through the firewall.
   If that does not happen in time, the change undoes itself. If you cannot run ssh yourself,
   ask the user to run that command."""
    else:
        workflow = f"""
Workflow:
1. Call get_status. 2. Call propose_change with structured ops.
3. Show the user the plain-English diff and warnings. Only a person can approve: ask them to run
   `fw-agent approve <proposal id>` on the gateway. They can view the proposal at
   {approve_base}<proposal id> (that page only shows it). You cannot apply changes yourself.
4. Use check_proposal to see whether it was approved and applied."""

    saved = [x["name"] for x in engine.rule_sets()["sets"]]
    if cfg.chat_can_apply:
        set_approval = "then, only after the user says yes, apply_change"
    else:
        set_approval = ("then the user approves it by running `fw-agent approve <proposal id>` on the "
                        "gateway; you cannot approve it yourself")
    sets_text = f"""
Saved rule sets: {", ".join(saved) if saved else "(none yet)"}.
Rule sets hold only outbound allow rules, never port forwards, DHCP reservations or DNS names.
Saving or deleting one needs the user's yes (propose_save_rule_set, propose_save_live_rules_as_set,
propose_delete_rule_set, {set_approval}).
Switching to a set is done by the user on the status page, or by a normal replace_all proposal.
A set marked needs_saving_again in list_rule_sets was saved under different gateway settings and
can't be switched to until it is saved again. To re-save a set exactly, pass its typed_rules from
list_rule_sets to propose_save_rule_set unchanged."""

    mcp = FastMCP("fwagent", instructions=system_prompt(cfg, engine.policy()) + "\n" + workflow + "\n" + sets_text)

    def _err(e: Exception) -> str:
        return f"Error: {e}"

    def _refuse_flood() -> None:
        waiting = [p for p in engine.open_proposals() if p.get("via") == "chat"]
        if len(waiting) >= MAX_OPEN_CHAT_PROPOSALS:
            raise EngineError(f"{len(waiting)} proposals from chat are already waiting for approval. "
                              "Ask the user to approve (`fw-agent approve <id>`) or discard (`fw-agent discard <id>`) some first.")

    def _proposal_out(prop: dict) -> str:
        out = {k: prop[k] for k in ("id", "summary", "diff", "warnings")}
        if not cfg.chat_can_apply:
            out["view_at"] = approve_base + prop["id"]
            out["note"] = ("Show the diff to the user and ask them to run `fw-agent approve " + prop["id"] + "` on the "
                           "gateway. view_at only shows the proposal. You cannot apply it.")
        return json.dumps(out, indent=1)

    @mcp.tool()
    def get_status() -> str:
        """Current firewall state: interfaces, outbound allow rules, configured port forwards, pending change, proposals waiting for approval, recent changes and most-blocked traffic."""
        engine.recover_expired()
        st = engine.status()
        st["recent_changes"] = [{k: c.get(k) for k in ("id", "time", "summary", "status", "via")} for c in st["recent_changes"]]
        if st["pending"]:
            st["pending"] = {k: st["pending"].get(k) for k in ("id", "summary", "confirm_by")}
        st["needs_repair"] = [{k: e.get(k) for k in ("id", "summary", "rollback_error")} for e in st["needs_repair"]]
        st["proposals"] = [{k: p.get(k) for k in ("id", "summary", "created_at")} for p in st["proposals"]]
        for r in st["rules"]:
            r.pop("created_at", None)
        return json.dumps(st, indent=1, default=str)

    @mcp.tool()
    def get_lan_inventory() -> str:
        """Show DHCP reservations, current leases, static DNS records and next low IP. Admin devices are read-only."""
        return json.dumps(engine.lan_inventory(), indent=2)

    @mcp.tool()
    def check_lan_hostname(hostname: str) -> str:
        """Check the IPv4 DNS answer for a configured or leased LAN hostname using the gateway DNS server."""
        inv = engine.lan_inventory()
        names = (set(inv["dns_records"]) | {r["hostname"] for r in inv["reservations"].values()}
                 | {r["name"] for r in inv["leases"].values()} | {d["name"] for d in inv["admin_devices"]})
        name = hostname.lower().removesuffix(".")
        if name not in {n.lower() for n in names}:
            return "Unknown LAN hostname"
        status, addresses = lookup(name, engine.config.lan_ip)
        return json.dumps({"hostname": name, "result": status, "addresses": addresses})

    @mcp.tool()
    def list_services() -> str:
        """Built-in service bundles (domains and ports each service needs)."""
        return describe_services()

    @mcp.tool()
    def propose_change(summary: str, ops: list[dict], user_request: str = "") -> str:
        """Propose DHCP reservation, static DNS or firewall changes including port forwarding. Nothing is applied by this call.

        ops: list of operations, each one of
          {"op": "add_rule", "rule": {id, title, service?, domains?, cidrs?, protocol?, ports?, devices?}}
          {"op": "remove_rule", "id": "<rule id>"}
          {"op": "set_enabled", "id": "<rule id>", "enabled": false}
          {"op": "replace_all", "rules": [<rule>, ...]}   (for "allow only X, block everything else")
          {"op": "set_reservation", "mac": "...", "hostname": "workstation", "ip": "..."}
          {"op": "remove_reservation", "mac": "..."}
          {"op": "set_dns", "hostname": "workstation", "ip": "..."}
          {"op": "remove_dns", "hostname": "workstation"}
          {"op": "set_port_forward", "protocol": "tcp", "wan_port": 8443, "ip": "192.168.10.10", "destination_port": 443}
          {"op": "remove_port_forward", "protocol": "tcp", "wan_port": 8443}
        List port_forwards with get_status. Choose tcp or udp. Any source reaching the WAN port can connect.
        Use get_lan_inventory before address changes. Combine operations in one proposal when requested.
        Returns a proposal id, a plain-English diff, warnings and (by default) how the user approves it."""
        try:
            _refuse_flood()
            prop = engine.propose(ops, summary, command=user_request, via="chat")
        except (PolicyError, EngineError, KeyError, TypeError, ValueError, AttributeError) as e:
            return _err(e)
        return _proposal_out(prop)

    @mcp.tool()
    def list_rule_sets() -> str:
        """Saved rule sets (named lists of outbound allow rules), which one the live rules match, and any files left out.
        Each set has its rules in plain English (rules), as rule objects to pass back to
        propose_save_rule_set unchanged (typed_rules), and needs_saving_again."""
        return json.dumps(engine.rule_sets(), indent=1)

    @mcp.tool()
    def propose_save_rule_set(set_id: str, name: str, rules: list[dict]) -> str:
        """Propose saving a named rule set (outbound allow rules only). Nothing is saved by this call.
        set_id: lowercase letters, digits and dashes. name: plain English, at most 80 characters.
        rules: the same rule objects replace_all takes. Saving over an existing set replaces it."""
        try:
            _refuse_flood()
            prop = engine.propose_set_save(set_id, name, rules, via="chat")
        except (PolicyError, EngineError, KeyError, TypeError, ValueError, AttributeError) as e:
            return _err(e)
        return _proposal_out(prop)

    @mcp.tool()
    def propose_save_live_rules_as_set(set_id: str, name: str) -> str:
        """Propose saving the allow rules in force right now as a named rule set. Nothing is saved by this call."""
        try:
            _refuse_flood()
            prop = engine.propose_set_save_live(set_id, name, via="chat")
        except (PolicyError, EngineError, KeyError, TypeError, ValueError, AttributeError) as e:
            return _err(e)
        return _proposal_out(prop)

    @mcp.tool()
    def propose_delete_rule_set(set_id: str) -> str:
        """Propose deleting a saved rule set. The live rules do not change. Nothing is deleted by this call."""
        try:
            _refuse_flood()
            prop = engine.propose_set_delete(set_id, via="chat")
        except (PolicyError, EngineError, KeyError, TypeError, ValueError, AttributeError) as e:
            return _err(e)
        return _proposal_out(prop)

    @mcp.tool()
    def propose_undo(change_id: str) -> str:
        """Propose undoing an earlier confirmed change (id from get_status or get_history). Needs approval like any change."""
        try:
            _refuse_flood()
            prop = engine.propose_undo(change_id, via="chat")
        except (PolicyError, EngineError) as e:
            return _err(e)
        return _proposal_out(prop)

    @mcp.tool()
    def check_proposal(proposal_id: str) -> str:
        """Whether a proposal is still waiting, was applied (and whether that change was kept), or was discarded."""
        try:
            prop = engine.store.load_proposal(proposal_id)
        except PolicyError as e:
            return _err(e)
        state = "applied" if prop.get("applied") else prop.get("state", "waiting")
        out = {"id": proposal_id, "state": state}
        entry = next((e for e in engine.store.history() if e["id"] == proposal_id), None)
        if entry:
            out["change_status"] = entry["status"]
        return json.dumps(out)

    @mcp.tool()
    def get_history(limit: int = 20) -> str:
        """Past changes, newest first."""
        hist = list(reversed(engine.store.history()))[: max(1, min(limit, 100))]
        return json.dumps([{k: e.get(k) for k in ("id", "time", "summary", "command", "status", "via", "diff")} for e in hist], indent=1)

    if cfg.chat_can_apply:
        @mcp.tool()
        def apply_change(proposal_id: str) -> str:
            """Apply a proposal. ONLY call this after the user explicitly approved the diff in this conversation.
            The change undoes itself unless it is confirmed in time: follow the `next` instruction in the result."""
            try:
                prop = engine.store.load_proposal(proposal_id)
                kind = prop.get("kind", "change")
                if kind == "switch":
                    return _err(EngineError("that is a rule-set switch; switches are made on the status page"))
                if kind in Engine.SET_KINDS:
                    entry = engine.approve_set_change(proposal_id, "chat user", origin="chat")
                    key = "saved" if entry["status"] == "saved" else "deleted"
                    return json.dumps({key: entry["set_id"]})
                entry = engine.apply(proposal_id, approved_by="chat user", rollback=True, origin="chat", side=side)
            except (PolicyError, EngineError) as e:
                return _err(e)
            change_id = entry["id"]
            return json.dumps({"change_id": change_id, "confirm_by": entry["confirm_by"], "next": (
                "Log in to the gateway again over SSH (a brand-new login from the same place, not this connection; "
                f"with OpenSSH add -o ControlPath=none) and run: sudo fw-agent confirm {change_id}. The gateway keeps "
                "the change once it has seen that new login come through the firewall. If that has not happened "
                "by confirm_by, the change undoes itself. If you cannot run ssh, ask the user to run that command.")})

    mcp.run()
