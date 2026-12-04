# CLAUDE.md: working rules for Claude on Agentic Router

These instructions cover Agentic Router. Keep its files outside any wiki ingestion workflow.
README.md is the user guide (install, WAN admin access, daily use, limits); this file is for
whoever changes the code. The project is public at github.com/bheemboy/agentic-router (MIT).

## What this is
An AI-assisted firewall for a Debian two-NIC gateway. Users ask in plain English ("allow NTP to
ntp.global.net"). An LLM turns that into a *structured policy change*, deterministic code validates
it and compiles it to nftables + dnsmasq, and it's applied with auto-rollback after the user approves.

There are two ways in, and both end in the same engine:
- **Command line:** `fw-agent "..."` -> `nl.translate` (Anthropic API, forced tool call) -> proposal.
- **Chat:** an assistant connects over SSH to `fw-agent mcp` and calls the MCP tools itself.

Besides outbound allow rules, the policy holds DHCP reservations, local DNS names and WAN port
forwards. The status page (`web.py`, `lan_view.py`) shows things; the one thing it can change is
switching the allow rules to a saved rule set, and only when the admin turns that on (rule 44).

## Layout
```
fwagent/
  config.py       admin config (YAML); the AI can never change it
  services.py     built-in service bundles (domains + ports)
  policy.py       Rule/Policy model, validation, change ops, plain-English diff, Store (JSON files)
  compiler.py     Policy -> nftables ruleset + dnsmasq config (pure functions)
  engine.py       propose / apply / confirm / rollback / undo / status; System wraps subprocess
  nl.py           plain English -> change, via the Anthropic API (CLI path only)
  cli.py          `fw-agent` entry point
  mcp_server.py   MCP stdio server (chat path; the connected assistant translates the request)
  rulesets.py     saved rule sets: files in `sets_dir`, which one is in force, config fingerprint
  web.py          status page (view-only except the rule-set switch, rule 44), six pages (Overview, Firewall, Network, Activity, Settings, Raw rules); LAN, optionally WAN (stdlib http.server, basic auth)
  lan_view.py     read-only DHCP lease and DNS diagnostics: the Network page and DNS lookups tab, and chat
deploy/           systemd units (boot, web, hourly refresh), CLI wrapper, logrotate
install.sh        Debian/Ubuntu installer
tests/            pytest suite (no root needed; uses System(dry_run=True))
  test_fwagent.py             core propose/apply/confirm flow, compiler output, `nft -c`
  test_review_fixes.py        regression tests for the numbered rules below (largest file)
  test_wan_admin.py           WAN admin access, lockout test, status-page listeners, HTTPS
  test_chat_lan.py            reservations and local DNS through the chat tools
  test_lan_view.py            lease and DNS diagnostics
  test_general_forwarding.py  TCP/UDP port forwards
  test_rdp.py                 older RDP forwards still load and show as TCP forwards
  test_status_layout.py       the six-page layout, old addresses, Settings
  test_reset.py               fw-agent reset: what it deletes, refusals, a reset cut short
  test_rule_sets.py           set store, save/delete proposals, switch and keep checks, CLI and chat tools
  test_rule_sets_page.py      the Firewall page dropdown and its one POST: token, origin, wording, escaping
  test_tunnel_account.py      the tunnel account: config, compiled lines, init record, checks, refusals
config.example.yaml  starting point for /etc/fwagent/config.yaml
```
`engine.py` is by far the largest module (about 1,800 lines) and holds nearly all the safety logic.

## Command-line and chat surface
`fw-agent` subcommands (`cli.py`): `do` (plain-English change; also the default when given a
sentence), `status`, `rules`, `history`, `proposals`, `approve`, `discard`, `undo`, `repair`,
`confirm`, `init`, `off`, `reset`, `show-config`, `hash-password`, `web`, `mcp`; and for the system only:
`boot`, `refresh`, `_watchdog`. `approve` also carries out a rule-set save or delete (never a switch).

MCP tools (`mcp_server.py`): `get_status`, `get_lan_inventory`, `check_lan_hostname`,
`list_services`, `list_rule_sets`, `propose_change`, `propose_save_rule_set`,
`propose_save_live_rules_as_set`, `propose_delete_rule_set`, `propose_undo`, `check_proposal`, `get_history`, and
`apply_change` only when `chat_can_apply` is true. There is no confirm tool (rule 4a).

State markers in `state_dir`, named throughout the rules below: `init-pending`, `init-confirmed`,
`off-pending`, `reset-pending`, `active-paths.json`, `learned.json`, `.lock`.

## Commands
```
# Run from the directory containing pyproject.toml.
python3 -m venv .venv && .venv/bin/pip install -e '.[mcp]' pytest   # .venv/ is git-ignored
.venv/bin/python -m pytest -q                        # run the whole suite
python -m fwagent.cli --config X.yaml --dry-run ...  # exercise the CLI without touching the system
python -m fwagent.cli --config X.yaml --dry-run show-config   # see generated nft + dnsmasq
nft -c -f file.nft                                   # syntax-check a generated ruleset
```
Without the `mcp` package the chat-tool tests are skipped; without `nft`, `dnsmasq` or `openssl` on
the machine, the tests that run those are skipped too. Say which were skipped when you report.

`tests/test_fwagent.py::test_compiled_ruleset_is_valid_nft` runs `nft -c` when nft is available. If nft is unavailable locally, syntax-check a generated ruleset on a test gateway, in a throwaway
namespace that needs no root and changes nothing there:
```
ssh admin@gateway.example 'unshare -Urn /usr/sbin/nft -c -f -' < ruleset.nft
```

## Working with a gateway
Use the SSH account and address provided by the administrator. Examples use
`admin@gateway.example`. Preserve the management connection, especially when
working remotely over the WAN port.
- **You have no root there, on purpose.** `sudo` asks for the owner's password, except for exactly
  two commands: `sudo /usr/local/bin/fw-agent mcp` and `sudo /usr/local/bin/fw-agent confirm <id>`.
  Anything else that needs root (installing, `fw-agent init`, editing `/etc/...`, restarting a
  service, rebooting) is the owner's to run: give them the exact command and say what it does.
  Don't look for a way around this.
- **Reading is fine:** `ip`, `ss`, `systemctl is-active`, files in the home folder. `/etc/fwagent`
  and `/var/lib/fwagent` are root-only.
- **Deploy** by copying a commit and letting the owner install it (safe to re-run; it does not
  switch the firewall on or off):
  ```
  # Run from the project directory.
  git archive --format=tar --prefix=fwagent/ HEAD . | ssh admin@gateway.example 'tar -x -C ~'
  # The administrator then runs: cd ~/fwagent && sudo ./install.sh
  ```
  Admin settings in `config.yaml` take effect only at `sudo fw-agent init` (rule 36).
- **Changing the firewall's rules** goes through the product itself: the MCP tools
  (`propose_change`, then `apply_change` after the owner says yes in chat), then a brand-new SSH
  login running `sudo fw-agent confirm <id>` (rule 38). Never edit nftables or dnsmasq files by hand.
- **Never** change or reload the SSH server, touch `authorized_keys`, or weaken the key-only
  setting. Never run anything on the gateway that the owner did not ask for.

## How the owner wants work done
- Plain English, no jargon; lead with what happened and what they need to decide.
- For a change of behaviour: agree the design with the owner first, write a short design and a
  plan under `docs/superpowers/`, then build test-first. Keep local plans out
  of version control.
- Have a different agent or model review plans and code changes before relying on them.
  Use a disposable copy for review.
- When a review or an owner decision adds a lasting rule, add it to the invariants in this file.
- One correction round per review, then bring what is left to the owner with a recommendation.
- Commit only on a development branch, and only what the owner has agreed to; pushing is the
  owner's call.

## Invariants: do not break these
1. **The LLM never produces firewall syntax.** It may only emit typed operations: `add_rule`, `remove_rule`,
   `set_enabled`, `replace_all`, `set_reservation`, `remove_reservation`, `set_dns`, `remove_dns`.
   General forwarding uses typed `set_port_forward` and `remove_port_forward` operations keyed by protocol and WAN port.
   (`set_rdp_forward` / `remove_rdp_forward` are accepted only as the older spelling of a TCP forward.)
   The LAN operations manage local IPv4 records through the same approval and recovery path. `Rule.from_dict` rejects unknown fields. Keep it that way. If you add
   rule capabilities, add typed fields plus validation, never a free-form/raw field.
2. **Protected rules are hard-coded in `compiler.py`** (LAN admin ports + web port, DNS, DHCP,
   NAT, DNS redirect, gateway output; and, only when the admin sets `admin.wan_sources` /
   `admin.wan_status_page` in config.yaml, SSH and the status page from the WAN port; and, only when the
   admin sets `admin.tunnel_account`, the tunnel lines in the output chain, rule 45). No policy
   content may add, remove or override them.
3. **Default deny** on input and forward. Outbound allow rules govern LAN -> WAN traffic. Owner-approved port mappings can forward TCP or UDP on a WAN port to a specific LAN address and port. No inbound
   port-forwards from policy without a design discussion with the owner. The two WAN admin rules
   come from config.yaml, never from policy (see rule 35).
4. **Every applied change goes through propose -> human approval -> apply -> confirm**, with rollback.
   Approval is a person's yes: typed at the command line, or given to the agent in chat when
   `chat_can_apply` is true. The one exception is a rule-set switch from the status page (rule 44):
   the Apply press of someone who knows the page password is the approval.
   Only one change may be open (`applying`/`pending_confirm`) at a time. Proposals are bound to a
   policy hash (stale ones are refused) and expire after 24 h.
4a. **Chat (MCP) can only propose** unless the admin sets `chat_can_apply: true` in config.yaml.
   Otherwise approval is `fw-agent approve` typed by a person; there is no approval on the status
   page, except for rule-set switches (rule 44). The MCP server never has a confirm tool: it runs inside the connection that applied the
   change (see rule 38). Don't add one.
4b. **All state changes hold `Engine._lock()`** (flock on `state_dir/.lock`): apply, confirm,
   rollback, watchdog, recovery, init. Public methods take the lock; `*_locked` helpers assume it is held.
4c. **Check before going live, restore on failure.** `_prepare()` checks both configs (nft -c,
   dnsmasq --test) before any live step. The history entry is written as `applying` before going
   live. Any exception in `_go_live` restores the backup, live, and marks the change `failed`.
4d. **Unconfirmed changes never survive:** watchdog -> `recover_expired()` (called by CLI, web loop,
   MCP) -> `boot_recover()` (boot unit, before dnsmasq).
4e. **`--dry-run` works in a temp sandbox** (`cli.make_engine`). It never writes real paths or state.
4f. **Treat stored data as untrusted when rendering.** Rule `created_at`/`source` are engine-owned
   (`policy.ENGINE_FIELDS` are stripped from proposed ops). Every value rendered in `web.py` is
   escaped, including formatted ones; `_when()` never echoes its input.
4g. **A failed live restore is `needs_repair`, never `rolled_back`.** It blocks new changes until
   `fw-agent repair` or a reboot (`boot_recover`).
4h. **`init` never removes `init-confirmed`.** Re-init on an activated gateway reloads. All checks run
   under the lock before any marker changes.
4i. **IPv4 and IPv6 destinations compile separately**; a /0 becomes `meta nfproto ipvX`, never "no match".
4j. **Undo refuses to overwrite later changes** to the same rules (`Engine.undo_conflicts`) unless
   forced from the CLI. Undo is `fw-agent undo` or the agent's `propose_undo`; the status page has none.
4k. **Policy changes need a confirmed first activation.** `apply()` refuses while `init-pending` exists
   or before `init-confirmed` exists (except in the dry-run sandbox). `repair()` does nothing when
   there is nothing to repair. Nothing but `init` may switch a fresh gateway on.
4l. **Recovery state is cleared only after the recovery worked.** `boot_recover` marks `repaired`
   after the nft load succeeds. An unconfirmed first activation is restored from its backup at boot
   and by `recover_expired()`.
4m. **Approval text is complete.** `describe_diff` lists every destination, port and device added or
   removed (`describe_rule(full=True)`, `_rule_changes`). Short forms are for the overview only.
4n. **Config permissions are strict types** (`config._bool`): a quoted "false" is an error, not true.
5. **Validation runs on the whole resulting policy**, not just the new op.
6. Anything rendered in `web.py` is HTML-escaped. The status page answers GET, plus a POST to exactly
   one address (`/firewall/rule-set`, rule 44); every other method and address gets 405. That POST
   is refused with 403 (after the password check) unless `status_page_can_switch_sets` is true at
   that moment. Nothing else on it changes state, and viewing it changes nothing.
   Page requests read through their own `Engine` object, separate from the recovery loop's.
7. Generated files are written to a temp path, checked (`nft -c`, `dnsmasq --test`), then moved.
8. Keep `compiler.py` deterministic and side-effect-free; system calls belong in `engine.System`.

### Added after the independent review (v0.1.4)
9. **Fail closed.** `ip_forward` is switched on only by the engine after a successful `nft -f`, and
   off when the table is removed. `install.sh` never enables routing. The boot unit loads the rules
   file in `ExecStartPre` before any Python runs. `boot_recover` attempts the load even if clean-up fails.
10. **Staging files never sit where dnsmasq reads them.** `Engine._staging()` puts them next to the
   nft file; they are removed in `finally` and at the start of every restore. `atomic_write` temp
   names start with a dot (dnsmasq skips dotfiles).
11. **State writes are atomic and fsynced** (`policy.atomic_write`); `Store.history()` skips lines it
   can't read. The `applying` record is on disk before anything goes live.
12. **A change is kept by a person's typed answer, or by `fw-agent confirm` passing the lockout
   test** (rule 38; owner's decision of 29 Nov 2026 for changes applied by agents). Viewing a page
   confirms nothing; no default-yes prompts. `init` needs the word "yes", and refuses a session
   that comes in through the WAN port unless `admin.wan_sources` covers it (`cli.admin_path_problem`).
   A rule-set switch from the status page is kept by the gateway's own keep checks (rule 44)
   instead, because it cannot change admin access.
13. **`init` and `apply` check that the configured ports exist** (`Engine._preflight`); `init` also
   needs the LAN address on the LAN port. Re-init on an active gateway is confirmed/undone like a first one.
14. **Config is re-read under the lock before every live change** (`Engine._reload_config`), so the
   web and MCP processes never re-apply settings they started with.
15. **Narrowing access cuts connections:** `conntrack -F` after any change that removes, pauses or
   alters an active rule, and after every restore.
16. **Learned addresses:** `cache-size=0` in dnsmasq; one `nftset=` line per domain; carried across
   apply, rollback and (via `learned.json`) reboot; `refresh_sets()` restarts their 24 h clock.
17. **Untrusted text:** rule titles match `policy._TITLE`; all patterns use `fullmatch`; addresses are
   normalised by `policy._norm_cidr`; summaries/commands go through `clean_text`; rule fields are
   type-checked, never coerced.
18. **Tests use a real-layout config** (dnsmasq file in its own folder) and run the real `nft -c` /
   `dnsmasq --test` when those are installed. Keep it that way.

### Added after review 5 (v0.1.5)
19. **Record before acting, everywhere.** `init` writes `init-pending` (fsynced, with its backup in
   place) before the first live step, and the marker is removed only after confirmation or a
   fully successful undo. `Store.append_history` finishes a cut-off last line before appending.
20. **Routing off is verified and comes first.** `_forwarding()` always raises on failure. Every path
   that removes the table (`switch_off`, undoing a first activation, restore to "no firewall")
   stops routing first and removes nothing if that fails.
21. **Boot never routes on an uncertain policy.** If any undo fails in `boot_recover`, the rules are
   loaded but `ip_forward` stays off and an error is raised. `recover_expired()` finishes the
   clean-up later and then switches routing back on (`_reload_if_missing_locked`).
22. **Chat permission is checked at use, not at start.** `Engine.apply/confirm(origin="chat")` re-read
   config under the lock and refuse unless `chat_can_apply` is true right now. So does
   `fw-agent confirm` for a change an agent applied (`applied_origin`).
23. **Refresh is per rule and time-limited.** `refresh_sets()` renews only addresses answered for one of
   that rule's own domains within `REFRESH_WINDOW` (`_recent_answers`); undated lines never count.

### Added after review 6 (v0.1.6)
24. **Confirming an activation is one atomic step** (`os.replace(init-pending, init-confirmed)`, then
   fsync), checked against the attempt's nonce under the lock. Never write one marker and then
   delete the other. An undone first activation always ends with no `init-confirmed`.
25. **A failed `conntrack -F` is a failed change or restore**, never ignored: revoked access might
   still be open. `init`/`apply` preflight checks the needed programs exist (`System.has`).
26. **Every blocked state has a way out.** `repair` works while the gateway is off (it settles the
   record and stays off). Boot reports an activated gateway whose rules file is missing.

### Added after review 7 (v0.1.7)
27. **A process never works against a state folder other than the one it locked.** `_reload_config`
   refuses if `paths.state_dir` changed. The rollback timer is started with `--state-dir` and is
   bound to the store that recorded the change. Backups carry `paths.json`, and restores go to
   the files the change replaced.
28. **An approval covers exactly what will be enforced.** Proposals carry `enforced_hash` (the compiled
   nft + dnsmasq output). `propose`, `open_proposals` and `apply` re-read config; `apply` refuses on
   a mismatch. Anything config adds to a rule (e.g. `allow_quic`) appears as a warning.
29. **The status page authenticates against the current config on every request that serves
   content** (`Engine.credentials()`), and locks (503) if the settings can't be read.
30. **Removing the table is verified** (`Engine._remove_table`). `off` stops routing, marks the gateway
   off, then removes the rules; if that fails it raises and leaves `off-pending` so status keeps
   reporting it until `fw-agent off` finishes.

### Added after review 8
31. **File locations are fixed while the firewall is on.** `active-paths.json` records where the rules
   file and dnsmasq file live (written at first activation, adopted on older installs).
   `Engine._refuse_if_paths_moved` runs after every config re-read in `apply`, `repair` and `init`,
   before anything is staged. Recovery, boot and the boot command's last-resort load use the recorded
   rules file, not whatever config says now. `apply` also refuses when a recorded file is missing;
   `init` and `repair` (`rebuilding=True`) may rebuild it.
32. **A missing config.yaml is an error, never "use what we remember".** `_reload_config` skips only
   for dry runs and engines built without a config file. Rollback and recovery don't re-read config.
33. **`off-pending` outranks `init-confirmed`.** `is_activated()` is false while it exists. Only
   `_finish_off_locked` (under the lock) removes it, and only after routing is off, the gateway is
   marked off and the table is verified gone. Status reads never change markers. The boot unit's
   pre-loader checks it too.
34. **"Not listed" is not "could not check".** `_table_state()` returns True / False (verified absent) /
   None (query failed). Removal succeeds only on False; reload happens only on False. On None the
   recovery loop does nothing at all, including not switching routing on.

### Added for WAN admin access and the view-only page (v0.1.8)
35. **Admin access from the WAN port is off unless the admin sets it, and is never policy.**
   `admin.wan_sources` (the word `any` or a list of ranges) opens `admin.tcp_ports`;
   `admin.wan_status_page` opens the web port, IPv4 only. The IPv4 SSH rule never accepts a packet
   addressed to the LAN address (passwords are allowed there). Nothing is placed before the
   `established` shortcut in the input chain: a drop by port there also hits replies to the
   gateway's own outbound connections (tried and withdrawn). Config rejects an empty
   `tcp_ports` with WAN SSH on, and a `web_port` that is also an admin port with either setting on.
36. **The admin settings in force are the ones `init` was confirmed with.** They travel inside the
   `init-pending` marker and become `init-confirmed` in the same atomic rename, for a first
   activation and a reload alike. `apply` and `repair` refuse (`_refuse_if_admin_changed`) when
   config.yaml differs, so an ordinary change can never switch admin access on, off or elsewhere.
37. **WAN SSH needs a key-only SSH server.** `_preflight` refuses unless `sshd -T` (for real and
   stand-in WAN-side addresses of both families, and for root and every account with a user number
   of 1000 or more except nobody (65534) that the system can list, because `Match User`/`Group` can differ per account)
   reports no way in without a key, and the running
   server offers only `publickey`. "Could not check" refuses, and that includes a WAN port with
   no address yet (no running server to ask). With `wan_status_page`, `_preflight` also refuses
   when anything other than the `fwagent-web` service (matched by process id, not by name) is
   listening on the web port. Agentic Router never edits or reloads the
   SSH server. `status()` repeats the on-disk check against the settings in force and only warns;
   it never closes the port and never knocks on the running server.
38. **The lockout test (`Engine.confirm(lockout_test=True)`, `fw-agent confirm`)** keeps a change
   only if the rules are loaded, the SSH server listens for that side (right network port and
   address family, not loopback) on every admin port, the
   deadline has not passed, and the firewall has accepted a brand-new SSH login since the change
   went live, on the side the change was made from. Failed checks roll back; a missing login
   refuses and can be retried. It uses the ports and network ports in force (the `init` record),
   reads the login counts from the `input` chain only (a policy rule may share the comment), and
   takes the side from the port the client is reached through (`cli.session_side`), not the
   address it connected to. It is there to catch mistakes, not to withstand a cheating agent:
   the count shows that someone got in, not who. Don't describe it as more than that.
39. **Counting lines** (`fwagent:new-ssh-lan` / `-wan`) sit directly before the accept they mirror,
   match only the first packet of a connection (`compiler.NEW_LOGIN`), cover SSH ports only, and
   never have a verdict.
40. **Each status-page listener is tied to its own network port** (`SO_BINDTODEVICE`). The WAN one
   serves only while the gateway is activated, its table is loaded, and the settings in force allow
   it; otherwise 503. A request must carry exactly one `Host` header naming the address it
   arrived at.

41. **The status page is HTTPS only on a real gateway.** Its certificate is self-made by
   `Engine.ensure_certificate()` (openssl; a server certificate, not an authority), under the state
   lock, and kept across restarts. A private key others can read is an error, never used and never
   silently replaced; an existing folder keeps its permissions. Never add a plain-HTTP listener or
   fallback beside it: if the certificate can't be made the page does not start, and
   `--dry-run web` is refused. The TLS handshake runs in the request's thread, never in the accept
   loop. `fw-agent status` shows the fingerprint; keep it there.

### Added for the six-page status layout
42. **While a switch-on is waiting for confirmation, no page states what it cannot know** (owner's
   decision of 30 Nov 2026). With `init-pending` present (`init_pending` in `status()` and
   `settings_view()`), the pages never say the firewall is off, never say settings are in force,
   and never state admin access from the internet side from the last confirmed record: they say
   "cannot say" and show the "Switch-on" item. A gateway that is simply off still says so.
   The Firewall page and Overview list only port forwards under "Let in from the internet"
   (owner's decision of 4 Dec 2026: the page is for colleagues); admin access from the WAN side
   is shown on Settings, and on the Firewall page only as a line saying SSH and/or this website
   are reached on the gateway itself, while in force and with no switch-on waiting. There is no
   rule Details page: `/rule/...` answers 303 to `/firewall`, after the same checks as every page.

### Added for fw-agent reset
43. **A reset is switch-off first, then deletion, and only a person at the command line starts it**
   (owner's decision of 3 Dec 2026). `Engine.reset()` holds the lock throughout: the ordinary
   switch-off steps, then `reset-pending` (fsynced, carrying where the generated files live), then
   the deletions with settings first, then the marker's removal. A failed switch-off deletes
   nothing. While `reset-pending` exists, `init` and `apply` refuse and status says so; only
   `fw-agent reset` finishes it, and the recovery loop and boot leave it alone. There is no reset
   tool in chat, no password-free sudo entry for it, and no flag that skips typing the word. It
   keeps `config.yaml`, the API key, the certificate and the lease list. Before anything changes
   it refuses a records folder that holds any of those (as written or through a link), or
   anything this program did not put there (`engine.RECORDS`): add new record files to that
   list. Links are removed, never followed. The DNS and DHCP service is stopped, set not to start at
   boot, and seen to be so before its settings file is deleted: without that file it would start
   with defaults that answer on every network port. The `proposals` and `backups` folders are
   emptied, never removed, because running programs write into them.

### Added for saved rule sets
44. **Rule sets: saving is approved by the owner, switching by whoever holds the page password, and
   only when the admin turned it on** (spec `docs/superpowers/specs/2026-12-03-rule-sets-design.md`).
   - A set holds outbound allow rules only, never port forwards, reservations or DNS names. Built in:
     `no-rules` ("No rules (block everything)"), which can't be saved over or deleted.
   - Sets are files in `paths.sets_dir` (default `/var/lib/fwagent-sets`), outside the records folder,
     so `fw-agent reset` keeps them. A bad or hand-edited file is left out and reported by `status()`.
   - Saving and deleting are proposals of their own kind (`save_set`, `delete_set`). A person approves
     them with `fw-agent approve` or, if `chat_can_apply`, in chat (`Engine.approve_set_change`, origin
     `human` or `chat` only). They never go live and never go through `Engine.apply()`. They go stale
     if the set file, or for "save the live rules" the live rules, changed since. They can't be undone.
   - Which set is in force is decided by comparing the live rules with each set, never by remembering.
   - A switch is a `replace_all` proposal of kind `switch`, made and applied only by
     `Engine.switch_to_set` through `apply(origin="page")`. Under the lock: the setting is checked
     at use (`status_page_can_switch_sets`, strict bool, default false), routing and rules must be
     loaded, a stale page is refused (live rules, set file), and the set's `config_fingerprint` must
     match what the current config compiles from its rules ("Gateway settings have changed since
     this set was saved; save it again."), so an approval covers what is enforced (rule 28).
   - `config_fingerprint` covers only what the set's rules contribute: the sorted multiset of nft
     lines and of dnsmasq lines that a policy holding only those rules compiles to beyond those of
     an empty policy, under the same config (`rulesets.config_fingerprint`, pure). Protected and
     admin rules, unrelated devices and DHCP settings are left out, so `fw-agent init` reloads and
     routine settings edits don't make saved sets unusable; allow_quic, the MACs of devices the
     rules name and the port names in rule lines are in. `rule_sets()` reports a mismatch as
     `needs_saving_again`; the page then offers no Apply for that set and `status` marks it, but
     the check under the lock is the guard. `rule_sets()` also returns each set's `typed_rules`
     (engine fields stripped) so chat can save a set again exactly.
   - No rollback timer: the switch is kept only if the keep checks pass (rules loaded, routing on,
     dnsmasq active); otherwise the existing restore path puts the old rules back (`failed`, or
     `needs_repair` if that fails too). The proposal is always discarded afterwards.
   - The one POST needs the password, one `Host` header naming the arrival address, an `Origin` (or
     `Referer`) naming this page, and a token (HMAC over base hash, set hash, set id and expiry, valid
     600 s), with exactly the expected fields. History records `via` `status page`,
     `approved_by` `status page from <address>`, and `kind` `switch` with `set_id` and `set_name`.
   - `Engine.propose(_extra=...)` takes only `PROPOSAL_EXTRAS` (a switch's kind and set binding) and
     can never override the fields it computes.

### Added for the tunnel account
45. **The tunnel account limits an SSH account's tunnels to LAN devices, and is never policy.**
   `admin.tunnel_account` (a Linux account name) is an admin setting like the WAN ones (rules 35, 36):
   it travels in the `init-pending` record and becomes `init-confirmed`, and `apply`/`repair` refuse
   when config.yaml differs. The rules use the account's user number, not its name: `init` looks it
   up and records both, and every change checks the number still matches (a deleted or recreated
   account is refused, naming the recorded number). The compiled output chain gets four lines for
   it, in this order (`compiler.tunnel_lines`): accept its established/related traffic, accept DNS
   to the gateway's own resolver on loopback, accept new TCP connections to the LAN network on the
   LAN port, then a counted reject (`fwagent:tunnel-refused`) of everything else. They
   never depend on policy and are left out of rule-set fingerprints (rule 44). Account checks
   (`_tunnel_account_problem`): it exists, is not root, has a user number of 1000 or more and not
   65534, and is not in the `sudo` group; `_tunnel_ssh_problem` asks the SSH server for the
   account's settings and requires: local forwarding only, no socket forwarding, no TTY, no X11,
   no agent forwarding, no user rc, and a forced command that is not "none". It does not check
   `PermitOpen` or which command is forced (the README recommends a fuller block). "Could not
   check" refuses. Old records compare missing tunnel keys as None (tunnels off). It
   is shown only on Settings and in `fw-agent status` (and as a problem item on the status page),
   never on the Firewall page or Overview, and not while a switch-on is waiting (rule 42). Like
   rule 38, it is there to catch mistakes: a tunnel login counts as a new SSH login.

## Conventions
- Python 3.11+, standard library first. Runtime deps are only PyYAML (+ optional `anthropic`, `mcp`).
- `mcp` must work on both 1.x (`mcp.server.fastmcp.FastMCP`) and 2.x (`mcp.server.mcpserver.MCPServer`).
- User-facing text is plain English and avoids jargon where possible.
- Add or adjust tests with every behaviour change; tests must not need root or network.
- Don't commit secrets. The API key lives in `/etc/fwagent/env` on the gateway only.

## Done means
Tests pass, generated nft passes `nft -c`, and the CLI `--dry-run` path works.
