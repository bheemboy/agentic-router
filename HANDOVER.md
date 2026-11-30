# Agentic Router maintainer handover

Agentic Router manages a two-interface firewall, DHCP and DNS through reviewed policy changes. See README.md for installation and gateway access.

## Design decisions
The gateway uses nftables for filtering and NAT. dnsmasq puts the addresses returned by LAN DNS lookups into firewall sets so domain rules can cover subdomains. LAN DNS is redirected to the gateway, and DNS over TLS and QUIC are blocked by default.

The assistant proposes structured operations. The gateway validates and compiles them, and the administrator controls approval, management access and rollback settings. The HTTPS website is read-only.

## How it works
1. A request arrives through `fw-agent "..."` (CLI → `nl.translate` → Anthropic API with a forced
   `propose_change` tool) or through MCP (`propose_change` tool called by the connected assistant).
2. `Engine.propose` applies the ops to a copy of the policy, validates the whole result, saves a
   proposal with a plain-English diff and warnings, and binds it to the current policy hash.
3. A human approves (CLI prompt, `fw-agent approve`, or a yes in chat when `chat_can_apply` is true; the status page is view-only).
   `Engine.apply` takes the state lock, then: generates both configs and checks them (`nft -c`,
   `dnsmasq --test`) with nothing live touched; backs up the current files and policy; records the
   change as `applying`; goes live (`nft -f` atomic table replace, re-adds learned IPs only for sets
   whose domain list is unchanged, installs the dnsmasq config, restarts dnsmasq). On any failure it
   restores the backup live and marks the change `failed`. On success it marks `pending_confirm` and
   starts a detached watchdog (`fw-agent _watchdog <id> <secs>`).
4. A confirm marks it kept: the CLI prompt, or `fw-agent confirm <id>` passing the lockout test
   (rules loaded, SSH listening, and a brand-new SSH login accepted by the firewall since the
   change went live; see §18). Otherwise the watchdog restores the backup. If the watchdog died, `recover_expired()`
   does it (run by CLI commands, a 10 s loop in the web service, and MCP `get_status`). If the
   gateway rebooted, `fw-agent boot` (boot unit, before dnsmasq) does it.
5. Domain rules: dnsmasq `nftset=/dom1/dom2/4#inet#fwagent#r_<id>_<hash>_v4,6#...` fills per-rule sets.
   `<hash>` is taken from the rule's domain list, so editing the domains gives fresh, empty sets.
   Forward-chain rules match `ip daddr @r_<id>_<hash>_v4` (+ optional `ether saddr @r_<id>_macs`).

On-box files: `/etc/fwagent/config.yaml`, `/etc/fwagent/env` (API key), `/var/lib/fwagent/{policy.json,history.jsonl,proposals/,backups/,.lock,init-pending,init-confirmed,off-pending,active-paths.json}`,
`/etc/fwagent/fwagent.nft`, `/etc/dnsmasq.d/fwagent.conf`, `/var/log/fwagent-dns.log`, `/etc/fwagent/tls/{cert.pem,key.pem}` (status page certificate),
`/etc/ssh/sshd_config.d/50-fwagent.conf` and `/etc/sudoers.d/fwagent` (written by the owner, not by Agentic Router).

## Current capabilities
Version 0.1.14 supports firewall policy, DHCP reservations, DNS records and IPv4 TCP/UDP port forwarding. The authenticated website displays the current policy and network diagnostics. Chat can propose changes for approval.

## Open verification questions
Check DNS set-element expiry with the target kernel and dnsmasq versions. Confirm first-activation rollback, DHCP renewal and DNS resolution on an isolated LAN. The proposed DHCP timing experiment is described in the [DHCP delay trial](DHCP-DELAY-TRIAL.md).

## 8. Gotchas
- `fw-agent init` turns the firewall on. From the WAN side it would lock you out, so it auto-reverts
  in 60 s unless confirmed. Boot-time loading (`fwagent-firewall.service`) only happens once
  `/var/lib/fwagent/init-confirmed` exists.
- dnsmasq applies only the **most specific** matching `nftset` line. That's why
  `compiler._domain_set_map` copies parent-domain sets onto subdomain lines. Keep this when changing grouping.
- Each apply recreates the nft table, which empties the sets. `Engine._learned_elements` /
  `_restore_elements` carry the learned IPs across.
- `ether saddr` device matching works only when devices are on the LAN segment itself (no extra router in between).
- Debian's own `/etc/nftables.conf` (flush + an accept-all `inet filter` table) is left as it is. Our
  unit loads after it, and an accept in another table can't override our drop.

## 10. Code review, 28 Nov 2026: findings and fixes
| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | A failed apply could leave new nft rules live with no rollback | Check both configs before going live; record `applying` first; restore the backup live on any failure, then mark `failed` | `test_live_failure_restores_previous_state`, `test_check_failure_changes_nothing_live` |
| 2 | A reboot in the confirmation window kept the unconfirmed change | Boot unit runs `fw-agent boot` (before dnsmasq): rolls back open changes, then loads the rules. Plus `recover_expired()` in case the watchdog died | `test_reboot_during_confirmation_window_undoes_change`, `test_expired_change_is_recovered_if_watchdog_died` |
| 3 | `--dry-run` wrote real config/state and removed the boot marker | Dry run uses a temp sandbox for state and generated files | `test_dry_run_never_touches_real_files` |
| 4 | Concurrent callers could break the one-pending-change rule; watchdog/confirm race | flock around every state change; confirm/watchdog re-check status under the lock; first activation uses an `init-pending` marker under the lock | `test_state_changes_are_serialized`, `test_one_pending_change_across_engines`, `test_watchdog_after_confirm_does_nothing` |
| 5 | MCP approval was only enforced by model instructions | MCP proposes only; a human approves on the authenticated status page or via `fw-agent approve`. `chat_can_apply` is an admin opt-in | `test_chat_cannot_apply_by_default`, `test_chat_can_apply_only_when_admin_opts_in`, `test_status_page_cannot_approve` (the page became view-only in v0.1.8) |
| 6 | Editing a rule's domains carried over old learned IPs | Domain set names include a hash of the domain list; learned IPs are restored only into sets that still exist | `test_editing_domains_does_not_carry_old_addresses`, `test_unchanged_domains_keep_their_addresses` |

Also fixed: the blocked-counter tile label. Hardware verification was pending at the time of this review.

## 11. Code review 2, 28 Nov 2026: findings and fixes
| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | Rule timestamps could inject stored HTML into the status page (`_when()` echoed unparseable input) | Engine sets `created_at`/`source`; values in proposed ops are ignored. `_when()` returns "unknown time" for bad values and escapes its output | `test_proposed_timestamps_are_ignored_and_rendered_safely` |
| 2 | A rejected re-init deleted `init-confirmed`, so the next boot skipped loading the firewall | CLI no longer touches the marker. `activate_initial()` runs all checks under the lock first; on an activated gateway it reloads and keeps the marker | `test_failed_reinit_keeps_boot_marker` |
| 3 | A /0 in either family removed the destination match, opening both IPv4 and IPv6 | Families compile separately; a /0 becomes `meta nfproto ipv4/ipv6` | `test_zero_prefix_stays_within_its_family` (+ `nft -c` check) |
| 4 | Undo could reverse later decisions (e.g. recreate a rule deleted after it was paused); web Undo applied immediately | `undo_conflicts()` blocks undo when a later change touched the same rules (CLI `--force` to override). Web Undo now opens the proposal for review | `test_undo_refuses_to_overwrite_later_changes`, `test_undo_without_conflict_still_works`, `test_status_page_has_no_undo` (v0.1.8: no web Undo) |
| 5 | (Carried over from the reviewer's earlier list) recovery marked a failed live restore as "rolled back" | New status `needs_repair`: files are restored but the running state may differ. It blocks new changes and shows a red banner. Cleared by `fw-agent repair` or at boot | `test_failed_live_rollback_is_not_reported_as_rolled_back`, `test_apply_failure_with_failed_restore_needs_repair`, `test_boot_resolves_needs_repair` |

The four other earlier findings were supplied in review 3 and are fixed in §12.

## 12. Code review 3, 28 Nov 2026: findings and fixes
| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | Boot marked `needs_repair` as repaired before the nft load | Marked `repaired` only after the load succeeds; a failed load leaves `needs_repair` | `test_boot_keeps_needs_repair_when_load_fails` |
| 2 | `fw-agent repair` could switch on a fresh gateway | Returns before any live step when nothing needs repair; refuses on a gateway that isn't activated | `test_repair_with_nothing_to_repair_touches_nothing` |
| 3 | A policy change could be applied during first activation | `apply()` refuses while `init-pending` exists, and before `init-confirmed` exists. A late init watchdog can't switch off a confirmed firewall | `test_no_policy_change_before_or_during_first_activation` |
| 4 | Reboot during first activation left the unconfirmed DNS/DHCP config installed | `boot_recover` restores the `init` backup before dnsmasq starts and loads nothing | `test_reboot_during_first_activation_restores_dns_config` |
| 5 | Approval text hid destinations after the third domain | Approval diffs list every destination, plus item-by-item `+`/`-` lines for changes | `test_approval_text_shows_every_changed_destination` |
| 6 | `chat_can_apply: "false"` parsed as true | Booleans must be real YAML booleans; `rollback_seconds` must be an integer from 10 to 600 | `test_config_rejects_non_boolean_permissions` |

Found while fixing, same class of problem:
- `apply()` worked on a gateway that was never initialised, which switched the firewall on without the
  `init` workflow (now refused; rules can only be added after `fw-agent init`).
- A first activation whose watchdog died stayed on unconfirmed (now expired by `recover_expired()`;
  `test_first_activation_expires_even_if_its_watchdog_died`).
- A rule with `::/0` plus a narrow IPv4 range was described as "any address" (now "any IPv6 address, 203.0.113.0/24").

**Behaviour change to tell the owner:** the allow list can't be changed before `fw-agent init` is
confirmed. Init starts with everything blocked; rules are added afterwards.

## 13. Independent review (fresh agent, 28 Nov 2026): findings and fixes in v0.1.4
The reviewer ran real nft 1.0.9 and dnsmasq 2.91 in network namespaces (Ubuntu 24.04 userland,
kernel 6.18; not Debian 13, no systemd). All findings were accepted.

| # | Finding | Fix | Tests (`tests/test_review_fixes.py`) |
|---|---|---|---|
| B1 | Boot failed open: any exception in `fw-agent boot` left routing on with no rules | `ExecStartPre` loads the rules file before Python; `boot_recover` loads even if clean-up fails; history reader skips damaged lines; installer no longer enables routing, the engine does after a successful load | `test_history_survives_a_line_cut_short_by_power_loss`, `test_boot_loads_rules_even_if_cleanup_fails`, `test_boot_command_never_raises_on_bad_config`, `test_boot_unit_loads_rules_before_python`, `test_routing_follows_the_rules` |
| B2 | `init` rollback didn't protect a WAN-side admin; no interface checks; re-init unconfirmed | Preflight (ports exist, LAN address present); refuses SSH sessions arriving via WAN; typed "yes" after testing a new connection; re-init is confirmed or undone | `test_init_refuses_unknown_or_unaddressed_ports`, `test_init_refuses_when_admin_comes_in_through_wan`, `test_init_needs_a_typed_yes_and_reload_is_undone_otherwise` |
| B3 | Staging file left in `/etc/dnsmasq.d` stopped dnsmasq | Staging next to the nft file, always cleaned up; combined `dnsmasq --test --conf-dir` after install | `test_failed_checks_and_failed_go_live_leave_no_staging_files`, `test_real_dnsmasq_accepts_the_config_folder_after_a_failed_apply` |
| H1 | Web/MCP re-applied start-up config | Config re-read under the lock before each live change | `test_apply_uses_config_as_it_is_now_not_as_it_was_at_start` |
| H2 | Removed rules kept existing connections | `conntrack -F` when access narrows and on restore | `test_connections_are_cut_when_access_is_narrowed` |
| H3 | Learned IPs expired after 24 h and were lost on rollback/boot | `cache-size=0`; carried over on restore; hourly `refresh_sets()`; saved and restored at boot | `test_dns_cache_is_off_so_every_lookup_reaches_the_firewall`, `test_rollback_keeps_learned_addresses`, `test_refresh_restarts_the_clock_and_boot_restores_saved_addresses` |
| H4 | ~25+ domains made an over-long dnsmasq line | One `nftset=` line per domain; over-long lines refused at proposal time | `test_many_domains_never_make_an_overlong_dnsmasq_line`, `test_domain_shared_by_too_many_rules_is_refused_at_proposal_time` |
| H5 | Web approval confirmed itself | "Keep this change" / "Undo it now" buttons with a countdown; viewing the page confirms nothing | `test_status_page_cannot_keep_or_undo_a_change` (v0.1.8: the buttons are gone; see §18) |
| M1 | Validation gaps (scope ids, overlapping ranges, trailing newline in ids, text booleans, raw address text) | `_norm_cidr`, `fullmatch`, strict types, ranges merged | `test_odd_input_is_rejected`, `test_set_enabled_needs_a_real_boolean`, `test_addresses_are_shown_exactly_as_they_will_be_applied` |
| M2 | Titles could forge approval text | Title character set; warnings first; summaries/commands cleaned | `test_odd_input_is_rejected`, `test_summary_and_request_text_cannot_carry_line_breaks`, `test_warnings_are_shown_before_the_change` |
| M3 | Missing table went unnoticed | `status()` reports it; banner; recovery loop and CLI reload it; installer masks `nftables.service` | `test_web_shows_when_the_firewall_is_off_or_not_loaded` |
| M4 | No sudo / `/usr/sbin` not on PATH | PATH set in scripts, units and `System.run`; `sudo` installed; `su -` documented | not testable here |
| M5 | State files not crash-safe | `atomic_write` + fsync everywhere; clear errors for damaged files | `test_state_files_are_written_atomically`, `test_damaged_proposal_or_policy_gives_a_clear_error` |
| M6 | Tracebacks on API errors | Caught and reported plainly | `test_ai_service_errors_are_reported_plainly` |
| L1 | Stale init watchdog | Nonce per attempt | `test_stale_init_watchdog_cannot_undo_a_newer_attempt` |
| L2 | Proposal flooding, unbounded files | Max 10 open chat proposals; hourly prune (30 days) | `test_chat_cannot_flood_proposals`, `test_old_files_are_pruned` |
| L3 | Web hardening | Host allow-list, idle timeout, login limit (10 per 5 min), nonce CSP, error pages | `test_web_rejects_other_host_names_and_limits_wrong_passwords`, `test_web_error_page_instead_of_traceback` |
| L4 | Dry run skipped syntax checks | Checks run in dry runs (skipped with a note if they can't run) | `test_dry_run_runs_the_real_syntax_checks` |
| L5 | No off switch | `fw-agent off`; uninstall steps in README | `test_routing_follows_the_rules` |
| L6 | DNS log world-readable | Created 0640 dnsmasq:adm | not testable here |
| L7 | Web service restart loop without a password | Exit code 78 + `RestartPreventExitStatus=78` | `test_web_command_exits_cleanly_without_a_password` |

Also added: an MSS clamp on forwarded connections (for PPPoE links); the watchdog runs under
`systemd-run` when available so it outlives the SSH session or web service; dnsmasq is kept
disabled until `init` is confirmed.

**End-to-end check run in a network namespace with real nft (`unshare -n`, veth ports, `systemctl`
stubbed):** init refused without the LAN address; Enter alone switched it off again; typed "yes"
kept it; a learned address survived a rolled-back change; `nft flush ruleset` was noticed and
repaired by the next command; boot with a damaged history line loaded the rules and enabled
routing; the `ExecStartPre` line alone loaded the rules with routing still off; `off` removed both.

### Still NOT verified (needs the real gateway)
1. Anything involving systemd: unit ordering at boot, `systemd-run` watchdog, dnsmasq
   enable/disable, `systemctl mask nftables`, the installer itself.
2. The hourly refresh's effect on set timeouts on Debian 13's kernel (the reviewer confirmed
   delete+add resets the timeout on kernel 6.18).
3. `conntrack -F` side effects on long-lived allowed connections through NAT (the reviewer saw an
   allowed flow survive; real-world apps may reconnect).
4. Whether Debian's `dnsmasq --test --conf-dir=/etc/dnsmasq.d,...` passes with the stock
   `/etc/dnsmasq.conf` and `/etc/dnsmasq.d/README`. If it doesn't, every apply fails safely
   (rules restored) and this check in `Engine._go_live` needs adjusting.
5. The Anthropic API call and model id (`claude-sonnet-5-5`, override with `FWAGENT_MODEL`).
6. Claude Desktop over SSH end to end.
7. The SSH-origin check through `sudo` (it reads parent processes' environments).

### Known remaining limits (accepted for now)
- Status page runs as root. (It was plain HTTP until v0.1.8; now HTTPS only, §18.)
- `conntrack -F` clears all tracked connections, not only those of the removed rule.
- No DNS cache on the gateway (`cache-size=0`): slightly slower lookups, by design.
- IPv4 LAN only. Rule titles are ASCII only.

## 14. Code review 5 (Codex, 28 Nov 2026): findings and fixes in v0.1.5
All six accepted; #1 was reproduced before fixing.

| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | A change recorded after a cut-off history line was unreadable, so nothing could undo it | `append_history` ends an incomplete last line before appending | `test_change_applied_after_a_cut_off_history_line_is_still_recoverable` |
| 2 | Boot enabled routing even when it could not undo an unconfirmed change | Rules are loaded, routing stays off, error raised; later recovery completes the undo and re-enables routing | `test_boot_keeps_routing_off_when_it_cannot_undo_and_recovers_later`, `test_boot_loads_rules_even_if_cleanup_fails` |
| 3 | `init` went live before recording the attempt | Marker and backup written before the first live step; marker kept until confirmed or fully undone | `test_init_is_on_record_before_anything_goes_live`, `test_process_death_during_init_is_undone_at_boot_or_by_recovery`, `test_init_marker_is_kept_until_undoing_has_worked`, `test_reinit_reboot_restores_the_confirmed_files` |
| 4 | Revoking `chat_can_apply` didn't affect a running chat session | Permission re-read under the lock on every chat apply and confirm | `test_revoking_chat_permission_takes_effect_in_a_running_chat_session` |
| 5 | `off` removed the rules before checking routing had stopped | Routing is stopped and verified first; on failure nothing is removed. Same order when undoing a first activation | `test_switch_off_stops_routing_first_and_reports_failure`, `test_init_marker_is_kept_until_undoing_has_worked` |
| 6 | Hourly refresh could keep stale addresses forever on a quiet gateway | Only addresses answered for that rule's own domains within 2 hours are renewed (aliases followed; undated lines ignored) | `test_refresh_only_keeps_addresses_recently_answered_for_that_rule` |

Note on #3: at boot, the unit's `ExecStartPre` still loads whatever rules file is on disk before
recovery runs, and that file can be an unconfirmed one. Routing is off at that point, the file is
default-deny, and recovery replaces it moments later; it only affects which LAN-side admin ports
are open for that moment.

The CNAME handling in `_recent_answers` assumes dnsmasq logs the lines of one answer together
("reply X is <CNAME>" followed by "reply Y is <address>"). Check this against a real
`/var/log/fwagent-dns.log` on the gateway; if it differs, addresses reached through aliases simply
expire after 24 h and are re-learned on the next lookup.

## 15. Code review 6 (Codex, 28 Nov 2026): findings and fixes in v0.1.6
| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | Power loss during confirmation could leave the gateway marked active with no rules file | Confirmation is a single atomic rename (first activation) or unlink (reload), fsynced. Boot removes `init-confirmed` when it undoes a first activation, and raises if an activated gateway has no rules file | `test_power_loss_during_confirmation_never_leaves_both_markers`, `test_boot_with_leftover_markers_from_an_older_version_ends_consistent`, `test_boot_reports_an_activated_gateway_without_rules_file` |
| 2 | An old prompt could confirm a newer activation | `confirm_initial(nonce)` verified under the lock; the CLI passes its attempt's nonce | `test_old_prompt_cannot_confirm_a_newer_activation` |
| 3 | A failed `conntrack -F` was ignored | Checked in apply (fails the change, rules restored) and in restore (`needs_repair`); preflight requires `conntrack` and the other programs | `test_failed_connection_reset_fails_the_change`, `test_failed_connection_reset_on_rollback_is_surfaced`, `test_init_refuses_when_a_needed_program_is_missing` |
| 4 | `off` during `needs_repair` left `repair` and `init` pointing at each other | `repair` on a switched-off gateway settles the record, keeps routing and rules off; `init` then works | `test_off_then_repair_then_init_is_a_working_way_out` |

Also: recovery enables dnsmasq if a power loss hit between the confirmation step and
`systemctl enable dnsmasq`.

## 16. Code review 7 (Codex, 28 Nov 2026): findings and fixes in v0.1.7
| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | Editing `state_dir` under a running service could leave an applied change with no rollback | Config reload refuses when `state_dir` differs from the locked store; the rollback timer is bound to its store with `--state-dir`; backups record the file paths they replaced | `test_changing_state_dir_under_a_running_service_blocks_changes`, `test_rollback_timer_is_bound_to_the_store_that_recorded_the_change`, `test_restore_goes_to_the_files_the_change_replaced` |
| 2 | Approval text could understate access after a config edit (e.g. `allow_quic`) | Proposals carry a fingerprint of the compiled output; `apply` refuses on mismatch and such proposals are no longer offered; config-added access is shown as a warning | `test_config_edit_that_changes_enforcement_invalidates_the_approval`, `test_unrelated_config_edit_does_not_invalidate_a_proposal` |
| 3 | A rotated status-page password stayed valid until the next config reload | Every request authenticates against freshly read settings; unreadable settings or an empty password lock the page (503) | `test_rotated_password_stops_working_at_once` |
| 4 | `off` reported success with the table still loaded | Table removal is verified; an unfinished switch-off is reported by `off`, `status` and the status page until it completes; routing stays off meanwhile | `test_off_reports_unfinished_shutdown_until_the_rules_are_really_gone`, `test_off_is_fine_when_the_rules_were_already_gone` |

Design note on #4: once routing is verified off, `init-confirmed` is cleared even if removing the
table then fails. That way boot and the recovery loop can't switch routing back on. What remains
in that case is a default-deny table filtering the gateway's own traffic, flagged by `off-pending`.
(Review 8 #3 makes `off-pending` itself the deciding marker; see §17.)

## 17. Code review 8 (Codex, 28 Nov 2026): findings and fixes (verified locally, uncommitted)
All four were confirmed by reading the code. Tests are in `tests/test_review_fixes.py` under "review 8".

| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | Editing `paths.nft_file` (or `paths.dnsmasq_file`) while the firewall is on made the next change back up "no file", so undoing it removed the running rules and stopped routing | The locations are recorded at first activation (`active-paths.json`). `apply`, `repair` and re-`init` refuse, before anything is staged or goes live, when config.yaml names a different location. Recovery and boot load the recorded rules file. Installs without the record: refused when a configured file is missing while rules are loaded (or can't be checked); otherwise the record is written by the next change or recovery pass | `test_moving_the_rules_or_dns_file_while_the_firewall_is_on_is_refused`, `test_install_from_before_the_location_record_is_protected_too`, `test_recovery_reloads_the_confirmed_rules_file_even_after_a_path_edit` |
| 2 | If config.yaml disappeared, a running status page or chat server kept using the password and chat permission it remembered | A missing file is an error like an unreadable one: the page locks (503), chat can't apply or confirm, nothing is proposed or applied. Rollback and recovery still work. Engines built without a config file, and dry runs, are unchanged | `test_missing_config_file_fails_closed_for_a_running_service`, `test_engines_without_a_config_file_and_dry_runs_work_as_before` |
| 3 | `fw-agent off` cut short between writing `off-pending` and removing `init-confirmed` left a gateway that boot and the recovery loop switched back on; a status read could even delete `off-pending` | `off-pending` wins everywhere: `is_activated()` is false while it exists, the boot unit's pre-loader and the boot command's last resort skip loading, boot and recovery finish the switch-off (`_finish_off_locked`) instead of reloading, and keep the marker if they can't. Reading status no longer changes anything. `init` after an unfinished switch-off is a clean first activation | `test_boot_after_an_interrupted_switch_off_stays_off`, `test_recovery_after_an_interrupted_switch_off_finishes_it_and_can_retry`, `test_init_after_an_interrupted_switch_off_is_a_clean_first_activation` |
| 4 | A failed `nft list table` looked the same as "no table", so `off` could report success with the rules still loaded | The check is `nft list tables` with three answers: loaded, verified absent (the query worked and doesn't list it), unknown (the query failed). Removal only counts as done on "verified absent"; on "unknown" it is still attempted, `off-pending` stays, and the recovery loop does not reload | `test_table_check_tells_absent_from_unknown`, `test_off_is_not_reported_done_when_the_rules_cannot_be_checked`, `test_failed_check_does_not_reload_and_missing_rules_still_do` |

Corrections after Codex reviewed the patch (same round):

| # | Problem in the first patch | Fix | Test |
|---|---|---|---|
| a | When the table check failed, recovery skipped the reload but could still switch routing on | `_reload_if_missing_locked` returns before touching routing when the table state is unknown | `test_unknown_table_state_never_switches_routing_on` |
| b | With the locations unchanged but a recorded file gone, a change still backed up "no file", and undoing it removed the running rules | `apply` refuses when a recorded file is missing. `init` and `repair` are still allowed: they write both files again | `test_change_is_refused_when_a_confirmed_file_has_gone_missing` |
| c | The boot command's last-resort load used the rules file config.yaml names now | It loads the recorded file (`active-paths.json`) when there is one, and still skips when `off-pending` exists | `test_boot_fallback_loads_the_confirmed_rules_file_and_respects_a_switch_off` |

Also: a location record is not adopted while a change is waiting for confirmation.

Known limit of (b): `fw-agent init` run to rebuild a missing rules file, then declined, goes back to
"no rules file", which removes the loaded rules and stops routing while the gateway is still marked
on. That is fail-closed and boot reports it; running `fw-agent init` again and confirming fixes it.

**Behaviour changes to tell the owner:**
- If the rules file or dnsmasq file has disappeared, changes are refused until `fw-agent init` has
  rebuilt them.
- To move the rules file or the dnsmasq file: `fw-agent off`, edit config.yaml, `fw-agent init`. The
  old files are left where they were; remove the old dnsmasq file by hand if it is in a folder
  dnsmasq reads.
- The background recovery (status page loop, any command) now finishes an unfinished `fw-agent off`
  by itself instead of waiting for the command to be run again.

**Also changed:** the test double `FakeSystem` answers `nft list tables`; the "switch-off not
finished" texts say the rules "may still be" loaded.

**Still open from this round:**
1. A gateway installed before this round keeps its old boot unit until `install.sh` is run again.
   Until then the pre-loader may load the rules file after an interrupted switch-off; routing still
   stays off and `fw-agent boot` removes the rules again.
2. An install without `active-paths.json` whose path is edited to a location where a file already
   exists, before any change or recovery pass has run on the new code, is not detected.
3. Not addressed (outside the four findings): the rollback timer and `fw-agent boot` are new
   processes that read config.yaml at start. If the file is missing then, the timer can't run (the
   status page's recovery loop still undoes the change) and boot falls back to the default paths.
4. `install.sh` still treats `init-confirmed` alone as "active" when deciding whether to leave
   dnsmasq running.
5. On the real gateway: check that `nft list tables` prints `table inet fwagent` as the tests assume.

## 18. WAN admin access, view-only status page, lockout test (29 Nov 2026): v0.1.8
The plan reviews led to: the WAN SSH rule never accepting the LAN address; admin settings being fixed at `init`; the page's WAN listener being tied to its port; no reloading of the SSH server by Agentic Router; and the lockout test using the firewall's own login counters (the owner decided it only has to catch mistakes). Tests: `tests/test_wan_admin.py`, plus rewritten page and chat tests in `tests/test_review_fixes.py`.

| What | How | Tests |
|---|---|---|
| Two settings, off by default | `admin.wan_sources` (`any` or a list), `admin.wan_status_page`; strict types; port sanity checks | `test_wan_sources_*`, `test_wan_status_page_must_be_a_real_boolean`, `test_wan_settings_need_sane_ports` |
| Protected WAN rules | SSH ports from the listed sources, never to the LAN address; page port IPv4 only | `test_wan_ssh_*`, `test_wan_status_page_rule_is_separate_and_ipv4_only` |
| Admin settings in force are fixed at `init` | Recorded inside `init-confirmed`, promoted atomically; `apply`/`repair` refuse on a difference | `test_an_ordinary_change_cannot_switch_wan_access_on` / `_off`, `test_declined_reinit_keeps_the_old_record`, `test_power_cut_before_confirmation_keeps_the_old_record` |
| Password guard | `sshd -T` for real and stand-in WAN-side addresses, plus what the running server offers; read-only | `test_wan_ssh_is_refused_*`, `test_guard_*`, `test_status_warns_using_the_settings_in_force` |
| New-login counters | Counting lines before the admin accepts; `Engine._new_ssh_logins()` | `test_new_ssh_logins_are_counted_before_they_are_accepted`, `test_engine_reads_the_counts` |
| `init` from a WAN session | Allowed when the WAN rule covers the session (address, port, not the LAN address) | `test_init_from_the_wan_side_*`, `test_wan_init_asks_for_a_new_ssh_connection_not_the_page` |
| View-only page | GET only (405 otherwise), no forms, own engine object for reads | `test_no_page_offers_a_way_to_change_anything`, `test_viewing_pages_changes_no_state`, `test_page_views_do_not_change_the_recovery_loops_settings` |
| Page on the WAN port | Second listener tied to the WAN port; serves only while protected; strict Host check | `test_both_listeners_start_together_on_one_port`, `test_wan_page_answers_only_while_the_firewall_protects_it`, `test_host_must_name_the_address_the_request_arrived_at` |
| Lockout test | `fw-agent confirm` / `Engine.confirm(lockout_test=True)`; no MCP confirm tool | `test_change_is_kept_once_a_new_login_has_come_through`, `test_no_new_login_means_not_kept_yet`, `test_a_login_on_the_other_side_does_not_count`, `test_change_is_undone_*`, `test_revoking_chat_permission_stops_an_agents_change_being_kept` |

**HTTPS only (owner's request, 29 Nov 2026).** The status page serves HTTPS on a real gateway and nothing else: `Engine.ensure_certificate()` makes a self-signed certificate with `openssl` the first time `fw-agent web` starts (`/etc/fwagent/tls/`, key 0600 in a 0700 folder, 15 years, kept across restarts so the fingerprint is stable; `paths.tls_cert` / `paths.tls_key` override the location). `StatusServer.get_request` wraps each accepted connection; the handshake runs in the request's own thread under its idle timeout. `fw-agent status` and the service's start-up line print the SHA-256 fingerprint for comparing on first visit. The test doubles serve plain HTTP (`System.ties_ports`); the TLS path is tested with a real `openssl`. Tests: `test_certificate_is_made_once_private_and_long_lived`, `test_half_a_certificate_is_replaced_not_used`, `test_page_is_served_over_https_only`, `test_a_real_gateway_always_serves_https`, `test_status_and_links_say_https_with_the_fingerprint`. Also: the status page password minimum is now 8 characters (owner's choice).

Codex (gpt-6.2-astra) reviewed the HTTPS change. It confirmed that the handshake runs in the worker thread under the 15 s timeout, that bad or plain-HTTP clients are closed without a traceback, that the fingerprint matches `openssl x509 -fingerprint`, and that the systemd unit's restrictions still let the service create `/etc/fwagent/tls/` and run openssl. Its five findings were fixed: `--dry-run web` would have served plain HTTP on the real address (now refused; `test_dry_run_never_opens_the_status_page`); the installer restarted the page only when the firewall was on, so an old plain-HTTP process could keep running (`test_installer_restarts_the_page_service_whatever_the_firewall_state`); a reused key's permissions were not checked and an existing shared folder was chmod-ed (`test_a_key_others_can_read_is_never_used`, `test_an_existing_shared_folder_keeps_its_permissions`); two processes starting at once could end with mismatched pairs (now under the state lock; `test_two_starts_at_once_end_with_one_certificate`); and a bare address in `Host` on port 443 was refused (`test_bare_address_is_accepted_on_the_default_https_port`). From its notes: the certificate is now a server certificate (`CA:FALSE`, `serverAuth`; `test_certificate_is_a_server_certificate_not_an_authority`), start-up lines are flushed to the journal, the README no longer promises a single warning, and the HTTPS tests were tightened (a silent client stays connected while other requests are served; plain HTTP must get no HTTP answer; both listeners are checked for TLS). Not done: a hard overall deadline per request (each read has its own 15 s timeout). These fixes were not re-reviewed.

**Behaviour changes to tell the owner:**
- The status page is `https://` only; `http://` no longer answers. Browsers warn once about the self-made certificate.
- The status page has no buttons. Approve with `fw-agent approve <id>` (or in chat with `chat_can_apply: true`); undo with `fw-agent undo <id>`.
- Changing port names, the LAN address, `admin.tcp_ports`, `admin.web_port` or the WAN settings needs `fw-agent init`; ordinary changes are refused until then.
- `fw-agent confirm <id>` now needs a brand-new SSH login to have come through the firewall since the change, and undoes the change if the rules are not loaded or SSH is not listening.
- The default ruleset has one more line in the input chain, counting new SSH logins from the LAN.
- With WAN SSH on, `init` and changes are refused while the WAN port has no address, because the running SSH server can't be checked then.
- `fw-agent init`, `apply` and `repair` now also need the programs `ss` and, with WAN SSH on, `sshd` and `ssh`.

**Code review (Codex, gpt-6.2-astra, 29 Nov 2026): all accepted; all fixed except 6, which is a documented limit:**

| # | Finding | Fix | Test (`tests/test_wan_admin.py`) |
|---|---|---|---|
| 1 | `web_port` set to a port the SSH server listens on would expose SSH through the page rule, with WAN SSH off and no password check | `_preflight` refuses `wan_status_page` unless whatever listens on the web port is the `fwagent-web` service itself (by process id), or nothing does; "can't check" refuses | `test_wan_page_is_refused_unless_the_page_service_owns_its_port` |
| 2 | With no address on the WAN port the running SSH server was never asked, so an un-reloaded server passed | No address is "could not check": refused | `test_wan_ssh_is_refused_while_the_wan_port_has_no_address` |
| 3 | A policy rule named `new-ssh-wan` shares the counter comment, so forwarded traffic counted as a login | Counts are read from the `input` chain only | `test_forwarded_traffic_never_counts_as_a_login` |
| 4 | An SSH listener tied to the other network port, or in an address family that side can't use, passed; ports came from config.yaml as it is now | Listener's device and address family are checked; ports and port names come from the `init` record | `test_listener_tied_to_the_other_port_does_not_count`, `test_listener_must_be_in_an_address_family_that_side_can_use`, `test_lockout_test_uses_the_admin_ports_in_force` |
| 5 | A LAN client connected to the WAN address was recorded as a WAN-side session | Side comes from the port the client is reached through | `test_session_side` |
| 6 | Narrowing or switching off WAN SSH (or removing an admin port) can leave an already-open WAN session usable through the `established` shortcut | **Not fixed; documented limit.** A first fix dropped such packets before the shortcut. The follow-up review showed it also dropped replies to the gateway's own outbound connections using that local port, and missed removed ports, so it was withdrawn. A proper fix closes the server-side SSH sockets at re-init/restore, which needs testing on the gateway | `test_nothing_is_dropped_ahead_of_the_established_shortcut` (guards against the withdrawn fix) |
| note | A late confirm whose undo failed said "has been undone" | Says `fw-agent repair` is needed | `test_late_confirm_with_a_failed_undo_says_so` |
| note | `--dry-run confirm` could print "Kept" | Prints a dry-run message and checks nothing | `test_dry_run_confirm_never_claims_the_change_was_kept` |
| note | README: WAN readers reached `init` before the WAN setup; MCP example address; comments on the same line in the `interfaces` example | README corrected | n/a |

The reviewer found no state-changing route on the status page, and confirmed both sudoers lines parse (`visudo` 1.9.15). A follow-up review of the fixes confirmed 2, 3, 5 and the notes, and asked for more on 1, 4 and 6 (the rows above include those corrections). A third review (asked for by the owner) traced the first-install sequence and concluded that the owner's SSH session and a second one survive `fw-agent init` over the WAN port. It found four more points, all fixed: the page-port check read only the first owner of a shared socket (`test_wan_page_is_refused_unless_the_page_service_owns_its_port`); with `wan_sources: any` a listener in a family the WAN port has no address in passed (`test_listener_must_be_in_an_address_family_that_side_can_use`); the setup advice added the LAN password exception before the firewall was on (README and the guard's message now add it afterwards; `test_first_install_keeps_ssh_key_only_until_the_firewall_is_on`); and `install.sh` let the dnsmasq package start with default settings before stopping it (`test_installer_keeps_dnsmasq_from_starting_during_package_install`; this predates 0.1.8). These last four fixes are unreviewed.

**Known limits (accepted):**
- The lockout test catches mistakes, not a cheating agent: the count shows that someone logged in through the new rules, not who. It does not check that a change allows too little or too much.
- The password guard does not detect an SSH exception for one user, client address or host name (`Match User` / `Match Address` / `Match Host`) other than the ones it probes.
- If SSH passwords are re-enabled later, boot and rollback still load the saved WAN rule; `fw-agent status` and the page warn, but the port is not closed automatically.
- Taking WAN access away (narrowing `wan_sources`, switching WAN SSH off, removing an admin port) refuses new connections at once but does not end a WAN SSH session that is already open; it lasts until closed or a reboot. (Forwarded LAN traffic has the same long-standing behaviour after `conntrack -F`, see §13.)
- An install from before 0.1.8 has no record of its admin settings, so LAN-side admin settings can still change without `init` there (no such install exists).
- An agent that cannot run `ssh` (Claude Desktop) cannot keep a change itself.
- `fw-agent init`'s WAN check runs just before activation takes the lock.

**To verify on the real gateway:**
1. An apply does not cut the agent's own SSH session (`conntrack -F` on narrowing changes).
2. `sshd -T -C ...` output matches what the guard parses, and the running-server probe prints `Permission denied (publickey)`.
3. The new-login counters go up on a real login and not on an already-open connection, including after `conntrack -F`.
4. The sudoers lines pass `visudo -c` and let the agent run exactly `fw-agent mcp` and `fw-agent confirm <id>`.
5. Both page listeners start together under systemd, each tied to its port.
6. The first `init` run from a WAN SSH session keeps that session alive long enough to test.

## 19. DHCP and DNS diagnostics verification
Independent review checked the view-only scope, bounded query history, escaping and DNS lookup dependency. The installer includes dnsutils. Local verification covered the complete suite (282 passed, five executable-dependent checks skipped) plus a passing authenticated route test. Live browser verification requires the owner to install 0.1.9.

## 20. Chat-managed DHCP and DNS (0.1.10)
The DHCP and DNS page also lists explicit static DNS records from the generated configuration. Chat can inventory addresses, propose independent or combined reservation and DNS edits, and check a known hostname through the gateway DNS server. The existing approve, apply, fresh-login confirm, recovery and undo flow covers both resources. Configuration-file devices remain owned by the administrator. Verify the restarted page, inventory, and an approved real client renewal after installation.

Verification: 297 tests passed. Four local nft checks and one dnsmasq check skipped because their executables are absent on the build PC. A test gateway separately accepted generated nft and dnsmasq configuration, and a temporary DNS instance on its isolated loopback returned the configured A record before any DHCP lease existed.

## 21. DHCP and DNS browser pages (0.1.12)
The DHCP page merges reservations and leases by MAC. DNS has Host Overrides with an explicit lookup and Recent Queries filtered by client IP. Old /lan links still work. History is limited to the newest 100 matching requests from the current log within 15 minutes. The page warns about incomplete history when the bounded read or log rotation could omit earlier requests in that window. The full suite passed 299 tests with five local binary-dependent skips, and the final focused suite passed eight tests including the additional hostname lookup check.

## 22. RDP forwarding and upgrade message (0.1.13)
Chat can list, set, retarget, and remove WAN IPv4 TCP forwards. Each entry has one external port, a usable LAN server address and fixed destination TCP 3389. Every WAN source can connect. Management ports are reserved. The authenticated RDP forwarding page lists configured ports and targets. Existing policies load with no forwards. Activate each actual mapping separately through proposal, approval and confirmation.

Independent review identified stale NAT connection tracking on retarget or removal. The compiler checks translated RDP connections in both directions; the engine deletes tracked connections matching the old WAN port and server. On a test gateway, an isolated three-node test routed two WAN ports to distinct TCP endpoints, blocked direct LAN access and an unconfigured port, and verified removal, retarget and selective session cleanup. Test listeners on the SSH and HTTPS ports remained reachable. An actual Windows sign-in awaits a Windows server.

On a gateway upgraded from 0.1.12, get_status confirmed active rules and IPv4 forwarding was enabled despite install.sh printing first-install instructions. The updated installer distinguishes an activated upgrade from initial setup and no longer prints a hard-coded OFF status.

Build PC regression suite: 304 passed, five skipped (four nft checks and one dnsmasq check, tools unavailable locally). The isolated packet test used the actual nftables and conntrack implementations.

## 23. General port forwarding (0.1.14)
The chat operations set_port_forward and remove_port_forward identify an IPv4 mapping by protocol and WAN port. A destination consists of a usable LAN IP and a destination port. TCP and UDP may share a WAN port independently. The website lists the four fields under Port Forwarding at /port-forwarding. Old /rdp links open the generic view. Stored RDP entries and history load as TCP mappings to destination port 3389. An older pending proposal whose policy or compiled fingerprint changed must be proposed again before approval.

TCP management ports and UDP 68 (WAN DHCP) are reserved. Rule removal and retarget clean up the selected protocol, WAN port, old target IP and old destination port. An isolated three-node test on a test gateway verified TCP and UDP on the same WAN port to different LAN servers/ports, direct traffic blocked, SSH and web test listeners reachable, and UDP removal preserving TCP. The build suite passed 313 tests and skipped five local tool-dependent checks (four nft, one dnsmasq).
The compiler explicitly guards forwarding with the IPv4 family. On the isolated network the gateway's own IPv6 UDP 546 listener answered even when the same numeric IPv4 WAN port was forwarded to another service.

## Project cleanup
Independent review checked runtime text, examples, tests and maintainer documentation for deployment-specific references. The sample configuration compiles in CLI dry-run mode.

## Agentic Router branding (0.1.15)
The website header and browser title show Agentic Router and the operating system hostname. Independent review confirmed the command, service units, Python distribution, saved configuration, browser authentication realm and chat server identity retain their existing identifiers for upgrades. The suite passed 313 tests, with five local executable-dependent skips.
