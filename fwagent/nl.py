"""Natural language -> structured policy change, via the Claude API.

Used by the command-line tool. (In chat, the connected assistant calls the MCP tools directly
and does this translation itself.) The model only returns a structured
change; it never sees or writes firewall syntax, and its output is validated
like any other proposal.
"""
from __future__ import annotations

import json
import os

from .config import Config
from .policy import OPS, Policy, describe_rule
from .services import describe_services

MODEL = os.environ.get("FWAGENT_MODEL", "claude-sonnet-5-5")

RULE_SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "string", "description": "short slug: lowercase letters, digits, dashes"},
        "title": {"type": "string", "description": "plain-English name shown to the user; max 80 chars; letters, digits, spaces and . , ( ) / & + ' _ - only"},
        "service": {"type": "string", "description": "a built-in service bundle name, if one fits"},
        "domains": {"type": "array", "items": {"type": "string"}, "description": "domain names; subdomains are included automatically; no wildcards or URLs"},
        "cidrs": {"type": "array", "items": {"type": "string"}, "description": "IP addresses or CIDR ranges (do not combine with domains)"},
        "protocol": {"type": "string", "enum": ["tcp", "udp", "both"]},
        "ports": {"type": "array", "items": {"type": "integer"}},
        "devices": {"type": "array", "items": {"type": "string"}, "description": "device names from the config; empty means all LAN devices"},
    },
    "required": ["id", "title"],
}

CHANGE_TOOL = {
    "name": "propose_change",
    "description": "Propose DHCP reservation, static DNS or firewall changes including port forwards. The user reviews it before it is applied.",
    "input_schema": {
        "type": "object",
        "properties": {
            "summary": {"type": "string", "description": "one plain-English sentence describing the change"},
            "ops": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "op": {"type": "string", "enum": list(OPS)},
                        "rule": RULE_SCHEMA,
                        "protocol": {"type": "string", "enum": ["tcp", "udp"]},
                        "destination_port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "wan_port": {"type": "integer", "minimum": 1, "maximum": 65535},
                        "mac": {"type": "string"},
                        "hostname": {"type": "string"},
                        "ip": {"type": "string"},
                        "id": {"type": "string"},
                        "enabled": {"type": "boolean"},
                        "rules": {"type": "array", "items": RULE_SCHEMA},
                    },
                    "required": ["op"],
                },
            },
            "question": {"type": "string", "description": "if the request is ambiguous, a short question to ask instead (leave ops empty)"},
        },
        "required": ["summary", "ops"],
    },
}


def system_prompt(config: Config, policy: Policy) -> str:
    rules = "\n".join(f"- [{r.id}] {describe_rule(r)}" for r in policy.rules) or "(none: everything is blocked)"
    devices = "\n".join(f"- {d.name}" for d in config.devices.values()) or "(none named; rules can only target all devices)"
    return f"""You translate requests about a network firewall into structured changes.

How this firewall works:
- Default: everything from the LAN to the internet is BLOCKED. Outbound rules allow selected traffic. Explicit port forwards allow WAN-to-LAN connections.
- Admin reachability and the LAN DHCP and DNS service ports are protected. You can manage DHCP reservations and local DNS records. Administrator-configured devices are read-only.
- Rules match LAN devices -> internet destinations (domains or IP ranges) on protocols/ports.
- Domains automatically include their subdomains. Prefer a built-in service bundle when one fits.
- Web traffic is TCP 443 (and 80). NTP is UDP 123. DNS-over-HTTPS and QUIC stay blocked unless asked.

Built-in services:
{describe_services()}

Named devices:
{devices}

Current allow rules:
{rules}

LAN records:
{json.dumps({"reservations": policy.reservations, "dns_records": policy.dns_records})}
- set_reservation requires mac, hostname and ip. remove_reservation requires mac.
- set_dns requires hostname and ip. remove_dns requires hostname. Use local IPv4 destinations.
- Change DHCP and DNS separately or in the same proposal. Firewall replace_all only replaces allow rules.
- In chat use get_lan_inventory to check leases and get the next low IP. Never guess a MAC or available IP.

Port forwarding:
{json.dumps(policy.forwarding_records())}
- set_port_forward takes protocol (tcp or udp), wan_port, ip (the LAN server), and destination_port.
- remove_port_forward takes protocol and wan_port. Both protocols can use the same WAN port.
- Any WAN source can connect. Ask for missing protocol, ports or server address before proposing.
- To move the WAN endpoint, remove the old mapping and set the new one in one proposal.

Guidance:
- "Close/block everything else" means the allow list should contain ONLY what the user named:
  use replace_all with the full new list (keep existing rules only if the user asked to keep them).
- "Block X" where X is currently allowed means remove_rule (or set_enabled false for "pause").
- To change an existing rule, remove it and add the new version.
- Never invent device names; for firewall rules use only the configured names. Identify new reservations by their verified MAC.
- Rule titles: short plain English, at most 80 characters, only letters, digits, spaces and . , ( ) / & + ' _ -
  (no colons, arrows or line breaks). Rule ids: lowercase letters, digits and dashes.
- Use a rule's own id from the list above when removing or pausing it.
- If the request is ambiguous or risky (e.g. "allow everything"), ask a short question instead.
Always respond by calling propose_change."""


def translate(command: str, config: Config, policy: Policy) -> dict:
    try:
        import anthropic
    except ImportError as e:
        raise RuntimeError("the 'anthropic' package is needed for plain-English commands: pip install anthropic") from e
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise RuntimeError("set ANTHROPIC_API_KEY (e.g. in /etc/fwagent/env) to use plain-English commands")
    client = anthropic.Anthropic()
    msg = client.messages.create(
        model=MODEL,
        max_tokens=2000,
        system=system_prompt(config, policy),
        tools=[CHANGE_TOOL],
        tool_choice={"type": "tool", "name": "propose_change"},
        messages=[{"role": "user", "content": command}],
    )
    for block in msg.content:
        if block.type == "tool_use":
            return json.loads(json.dumps(block.input))
    raise RuntimeError("the model did not return a change")
