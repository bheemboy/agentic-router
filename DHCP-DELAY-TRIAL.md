# Proposed DHCP delay trial

Implement one typed lab setting for the test LAN. A connected assistant should be able to propose “delay DHCP replies on the test LAN so lease acquisition takes about nine seconds,” show the affected interface and requested delay, and restore normal DHCP. Keep the existing human approval and keep/rollback flow. Share the structured operation across MCP clients. CLI-specific natural-language translation may remain provider-specific. Extend the documented policy contract explicitly for this setting. Use deterministic validation and compilation. Keep management access and unrelated traffic usable. Include rootless tests for normal, delayed and restored configurations. Report separately what was requested, what was applied and what was actually measured.

## Acceptance on the target

1. From the gateway console, identify the WAN and LAN ports. Use an isolated switch or VLAN with this router as the sole DHCP server. Record gateway and client software versions.
2. With normal DHCP, verify the client gets a lease, its hostname resolves to that address, and it can reach a known test service. Record lease acquisition time from the client log or a capture on the lab port.
3. Use an assistant to request the delayed profile. Review and approve. Repeat lease acquisition under the same DNS conditions. Record actual elapsed time, the assigned address and whether the service was reachable. A configured delay alone is insufficient evidence.
4. Restore normal DHCP and repeat the measurement. Also let one pending profile expire without confirmation and check from the client that normal timing returns.
5. Record pass, fail or the specific missing prerequisite for each observation. Use local tests for iteration and the physical run for timing and client behavior.

## Review handoff

Run `tools/lab-relay DHCP-DELAY-TRIAL.md` once from the development checkout when ready to implement. Use locally authenticated Claude Code and Codex CLIs plus the project's Python test environment. Claude edits, the runner executes pytest, and Codex reads the same tree. The relay passes actionable findings back once. A ready decision releases the change for hardware testing. An unresolved disagreement comes back with both reports in the printed transcript directory. The operator conducts the target trial.
