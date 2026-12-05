# Agentic Router

Agentic Router is a router and firewall you manage through chat. The website shows the gateway’s actual hostname beside the product name.

You manage the firewall by asking for what you want ("open YouTube but block everything else",
"allow NTP to ntp.global.net"). You see the change in plain English, you approve it, and it's
applied with an automatic undo in case something breaks. A status page on your LAN shows what's allowed.

```
Internet ── [WAN port] ── Debian gateway (nftables + dnsmasq + Agentic Router) ── [LAN port] ── your network
```

Keep console access available during the first installation.

## How it stays safe

- **The AI never writes firewall rules.** It can only propose changes to a small, structured allow list.
  Ordinary code checks each change and compiles it to nftables. Firewall syntax, unknown fields,
  wildcards, URLs, LAN addresses, odd address forms and unknown devices are rejected.
- **Everything is blocked unless allowed.** That includes outside DNS servers (they're redirected
  to the gateway), encrypted DNS on port 853, and QUIC.
- **Protected rules can't be changed by any command:** admin access (SSH, status page) from the LAN,
  DNS and DHCP for the LAN, NAT, and the gateway's own traffic.
- **Every change needs a person's yes before it is applied.** At the command line you type it. In
  chat the assistant can only propose, and you run `fw-agent approve <id>` on the gateway; if you
  set `chat_can_apply: true`, you say yes in the chat and the assistant applies it.
- **A change only stays if admin access still works.** At the command line you check and answer.
  For a change applied by an assistant, the gateway runs a lockout test: it keeps the change only
  after it has seen a brand-new SSH login come through the new rules. Otherwise the change undoes
  itself after 60 seconds. This holds if the gateway restarts in that window, or the background
  timer dies. The lockout test catches mistakes; it does not check that a change allows too little
  or too much.
- **The status page is view-only, with one optional exception.** It can't change anything unless you turn on rule-set switching (see "Rule sets"). That is off by default.
- **Admin access from the internet side is off** unless you switch it on, and then it is SSH with
  a key only (see "Admin access from the WAN side").
- **The approval text is complete.** Every destination, port and device is listed, warnings come
  first, and addresses are shown exactly as they will be applied.
- **It fails closed.** Routing is switched on only after the rules are loaded. At boot the rules file
  is loaded before anything else runs. If a change fails halfway, the previous rules are put back.
- **Removing or pausing a rule cuts connections** that were opened under it.

## Before you install: read this

- **Use a machine you can reach by keyboard and screen** (or serial console) for the first install.
- **Switch the firewall on only from a computer plugged into the LAN port, or from the console,**
  unless you have set up admin access from the WAN side (below). Once it's on, admin access works
  only from the LAN side by default. `fw-agent init` checks this and refuses if you're connected
  through the internet-side port in a way the firewall would then cut off.
- **Don't plug the LAN port into a network that already has a router.** The gateway hands out
  addresses (DHCP) on its LAN port and would conflict with the other router. The LAN port goes to
  a switch or access point that only your devices are on.
- **The LAN must use a different address range from the WAN side.** If your internet router uses
  192.168.1.x, the default 192.168.10.x is fine. (The gateway behind an internet router works fine.)
- **Everything is blocked until you add rules.** Rules can only be added after `fw-agent init` is
  confirmed, so LAN devices have no internet access until you add your first rules.

## Install

**Upgrading an existing gateway?** Run the new installer on the gateway with `sudo ./install.sh`. Agentic Router uses the existing `fw-agent` command, service names, configuration, and policy. Your chat client can keep using its current SSH command.

1. **Install Debian 13** (netinst, https://www.debian.org/download): at "Software selection" choose
   only *SSH server* and *standard system utilities*.
2. **Find your port names** with `ip link` (e.g. `enp1s0`, `enp2s0`). Decide which is WAN (internet)
   and which is LAN.
3. **Network setup.** Give the LAN port a fixed address in `/etc/network/interfaces`:
   ```
   # WAN: address from the upstream network
   allow-hotplug enp1s0
   iface enp1s0 inet dhcp

   # LAN: this gateway's address
   auto enp2s0
   iface enp2s0 inet static
       address 192.168.10.1/24
   ```
   Then `systemctl restart networking` (or reboot).
4. **Copy this folder to the gateway and run** `sudo ./install.sh`. If `sudo` isn't installed (you
   set a root password during the Debian install), run `su -` first and then `sh ./install.sh`.
   The installer does not switch the firewall or routing on.
5. **Edit `/etc/fwagent/config.yaml`:** port names, LAN address, DHCP range and any devices you want
   to name (by MAC address). Run `fw-agent hash-password` and paste the result in.
6. Optional: to use plain-English commands on the command line, put an Anthropic API key in
   `/etc/fwagent/env`. MCP chat clients do not need this gateway API key.
   **If you will manage this gateway from the internet side,** do the steps in "Admin access from
   the WAN side" (below) now, before the next step.
7. **From a computer on the LAN port (give it the address 192.168.10.2 by hand for this first step),
   or from the console,** run `fw-agent init`. It checks your port names and addresses, switches
   the firewall on, and asks you to test with a *new* connection before you type `yes`. Without
   that `yes` it switches itself off again after 60 seconds.
8. `systemctl restart fwagent-web` and open `https://192.168.10.1:8080/` (see "Status page" for the
   one-time browser warning).
9. Add your first rules (see below). Then reboot once and check that everything comes back.

After editing `config.yaml` later (for example a new device or a different SSH port), run
`fw-agent init` again. It reloads with the new settings and asks you to confirm in the same way.
Admin settings (port names, the LAN address, `admin.tcp_ports`, `admin.web_port` and the two WAN
settings below) only take effect at `fw-agent init`; until then ordinary changes are refused, so a
change can never switch admin access on or off by accident.

### Admin access from the WAN side

Use this when the gateway sits somewhere you can usually reach only from the internet-side
network. Both settings are off unless you add them to the `admin:` section of `config.yaml`:

```yaml
admin:
  wan_sources: any            # SSH from the WAN port, from any address, with a key only
  # wan_sources: [198.51.100.0/24]   # or only from these addresses
  wan_status_page: true       # the view-only status page can be opened from the WAN port
```

Set it up in this order:

1. Copy your SSH key to the gateway (`ssh-copy-id user@gateway`) and check that key login works.
2. Make the SSH server refuse passwords. Put this in `/etc/ssh/sshd_config.d/50-fwagent.conf`,
   then run `systemctl reload ssh`:
   ```
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   ```
3. Add the settings to `config.yaml` and run `fw-agent init`. You can run it over your WAN-side SSH
   session; it asks you to open a second SSH connection the same way and then type `yes`.
4. After changing `wan_status_page`, also run `systemctl restart fwagent-web`.
5. Optional, and only once the firewall is on: to let people on the LAN side log in with a
   password, add these two lines below the others (use your own LAN address) and reload again.
   Don't add them earlier: until the firewall is on, a connection from the WAN side that is
   addressed to the LAN address would get this exception too.
   ```
   Match LocalAddress 192.168.10.1
       PasswordAuthentication yes
   ```

`fw-agent` checks step 2 for you before it opens the port, at `init` and before every change: both
the SSH server's settings and what the running server actually offers. If a password could still
get in, or it can't check, it refuses and shows the lines from step 2. It never changes or reloads the
SSH server itself. The WAN port needs to be connected and have its address for this check, so
`init` and changes are refused while it has none.

The check asks about `root` and every person's account (user number 1000 or more, except
`nobody`), so a `Match User` or `Match Group` block that lets one account use a password from the
WAN side is refused too. It can only ask about accounts the gateway can list: system accounts below
1000 are not asked about, and nor are directory accounts (LDAP, sssd) that the gateway doesn't list.
Don't give any of those a password exception.

Things to know:
- **An address list can lock you out.** If you list addresses and later connect from a different
  one, the firewall drops you before your key is looked at. `any` relies on the key alone.
- **Not detected:** an exception in the SSH server's settings for one particular user, client
  address or host name (`Match User`, `Match Address`, `Match Host`).
- **Taking access away does not end a session that is already open.** If you narrow `wan_sources`,
  switch WAN SSH off or remove an admin port, new connections are refused at once, but an SSH
  session that is already open from the WAN side can keep working until it is closed or the
  gateway restarts. Close such sessions yourself (or reboot) when it matters.
- **If the SSH settings are changed later** so that passwords work again, `fw-agent status` and the
  status page show a warning. The port is not closed automatically, because that could lock you
  out.
- The status page from the WAN side still needs its password. Anyone holding it can see what your
  network is allowed to reach.

### SSH tunnels for colleagues

Use this when colleagues on the internet side need to reach a device on your LAN (a remote desktop,
a web page, another SSH server) without getting any access to the gateway. They log in to one
shared account on the gateway, and the firewall limits what that account can do:

- It **can** open a tunnel to any device on the LAN, and nothing else.
- It **cannot** reach the internet, the gateway itself (other than its name service), or anything
  that is not a device on the LAN. It has no shell and no way to run commands.
- From a LAN device, the allow rules apply as usual: a tunnel does not skip them.

Set it up in this order:

1. Make a new account for it. Use a new one: never an account that has sudo rights of any kind
   (such as your own login), and never one in the `docker`, `adm` or `shadow` groups. Only the
   `sudo` group is checked for you.
   ```
   sudo adduser --disabled-password --gecos "" admin
   ```
2. Make one shared key without a passphrase, and put its public half in the account's
   `authorized_keys` (`~admin/.ssh/authorized_keys`, owned by `admin`, mode 600). Give colleagues the
   private file `tunnel-key`.
   ```
   ssh-keygen -t ed25519 -N "" -f tunnel-key
   ```
3. Tell the SSH server what the account may do. Add this to the end of
   `/etc/ssh/sshd_config.d/50-fwagent.conf`, check it with `sshd -t`, then run
   `systemctl reload ssh`:
   ```
   Match User admin
       AllowTcpForwarding local
       AllowStreamLocalForwarding no
       PermitOpen any
       PermitTTY no
       X11Forwarding no
       AllowAgentForwarding no
       PermitUserRC no
       ForceCommand /usr/sbin/nologin
   ```
4. Add the account to `admin:` in `config.yaml`, then run `sudo fw-agent init`:
   ```yaml
   admin:
     tunnel_account: admin
   ```

`fw-agent` checks the account at `init` and before every change. The account must exist, must not
be root, must have a user number of 1000 or more (and not 65534), and must not be in the `sudo`
group. It also asks the SSH server what it would let that account do, and refuses unless the answer
shows local forwarding only, no socket forwarding, no terminal, no X11, no agent forwarding, no
user rc file, and a forced command (any command, not "none"), or if it can't be found out. It does
not check `PermitOpen` or which command is forced: the block above is what we recommend, but only
the settings just listed are enforced by the check. If the account is deleted or recreated later,
changes are refused and the message names the user number it was set up with: recreate the
account with that number, or restart the gateway.

#### Steps to give a colleague

They need three things from you: the file `tunnel-key`, the gateway's address, and the address of
the device on the LAN (plus their own login for that device, if it is an SSH server). The steps
work on Linux, Mac, WSL and Windows PowerShell.

One-time setup:

1. Save `tunnel-key` in your `.ssh` folder (`~/.ssh/`, or `C:\Users\<you>\.ssh\` on Windows).
2. Make it readable only by you. On Linux, Mac or WSL:
   ```
   chmod 600 ~/.ssh/tunnel-key
   ```
   On Windows, in a Command Prompt in the `.ssh` folder:
   ```
   icacls tunnel-key /inheritance:r /grant:r "%USERNAME%:R"
   ```
3. Add this to the file `config` in the same `.ssh` folder (create it if it isn't there), so the
   tunnel key is used only for the gateway:
   ```
   Host gw-tunnel
       HostName <gateway>
       User admin
       IdentityFile ~/.ssh/tunnel-key
   ```

To reach an SSH server on the LAN:

```
ssh -J gw-tunnel user@192.168.10.30
```

`-J` ("jump") goes through the gateway to the device: you end up at the device's command line, and
the gateway only passes the traffic along. The first time, it asks you to accept two fingerprints
(the gateway's, then the device's). The device is reached with your own login for it, not the
tunnel key.

To reach anything else (a remote desktop, a web page):

```
ssh -N -L 13389:192.168.10.20:3389 gw-tunnel
```

Leave that window open; it shows nothing while it works. Then point your remote desktop client at
`localhost:13389`. `-L` opens a port on your own computer that leads to a device behind the
gateway: `13389` is the port on your computer (any free number above 1024), `192.168.10.20` is the
device, and `3389` is the port on that device. For a web page use, for example,
`-L 8443:192.168.10.20:443` and browse to `https://localhost:8443`. `-N` means "no command line,
just keep the tunnel open".

- Always use `-J` or `-N -L`. A plain `ssh gw-tunnel` closes at once, because the account has no
  shell.
- Without the `config` entry, the same tunnel is
  `ssh -i tunnel-key -N -L 13389:192.168.10.20:3389 admin@<gateway>`.
- PuTTY needs the key converted to a `.ppk` file with PuTTYgen.

Things to know:
- **One key for everyone.** To take access away from one person, make a new key and give it to
  everyone else.
- **A tunnel login counts as a new SSH login** for `fw-agent confirm`, so it can satisfy the
  lockout test. The test shows that someone got in, not who.
- **Use device addresses, not names.** The account may ask the name service (DNS) running on the
  gateway itself, but the gateway looks names up through whatever `/etc/resolv.conf` lists. If that
  is another server (for example your company's), the account can't reach it, so names don't work
  in tunnels: write `-L 13389:192.168.10.20:3389`, not a device name. Names work only when
  `/etc/resolv.conf` points at the gateway's own name service (its LAN address). Then the account can
  look up any name through it; we accept that as a small leak: names, nothing else.
- Status: `fw-agent status` and the Settings page show whether tunnels are on, and warn if the
  account or the SSH settings no longer match.

### Checks worth doing on the first install
```
nft list table inet fwagent        # the rules are loaded
sysctl net.ipv4.ip_forward         # 1 while the firewall is on
systemctl status dnsmasq fwagent-firewall fwagent-web fwagent-refresh.timer
journalctl -b -u fwagent-firewall  # after a reboot
```
From a LAN device: a website you allowed loads, one you didn't allow doesn't.
(`ping` to the internet is always blocked for LAN devices, so it isn't a useful test.)

## Using it

### On the gateway (command line)
```
fw-agent "open youtube but close everything else"
fw-agent "allow NTP to ntp.global.net"
fw-agent "let office-pc-1 get Windows updates"
fw-agent status          # what's allowed, what's blocked, anything needing attention
fw-agent history         # every change, with ids
fw-agent undo <id>       # refuses if a later change touched the same rules (--force to override)
fw-agent proposals       # changes waiting for approval (e.g. from chat)
fw-agent approve <id>    # review and apply one of them
fw-agent confirm <id>    # keep a change an assistant applied: run it from a NEW SSH login
fw-agent show-config     # the generated nftables + dnsmasq config
fw-agent --dry-run "..." # try a command on a throwaway copy; nothing on the system changes
fw-agent repair          # only if told to: re-applies the rules after a rollback that hit an error
fw-agent off             # switch the firewall and routing off (LAN loses internet access)
fw-agent reset           # switch off and delete all rules, records and history (see "Starting over")
```

### From an MCP chat client
In Claude Desktop, add an MCP server that runs Agentic Router on the gateway over SSH
(Settings → Developer → Edit config):
```json
{
  "mcpServers": {
    "firewall": {
      "command": "ssh",
      "args": ["-T", "admin@192.168.10.1", "sudo", "/usr/local/bin/fw-agent", "mcp"]
    }
  }
}
```
The same command works for any assistant that speaks MCP (Claude Code, Codex). Use SSH key login.
If you reach the gateway from the WAN side, put its WAN address in place of `192.168.10.1`.
To let that user run only these two commands without a password, add these lines with
`visudo -f /etc/sudoers.d/fwagent` (it checks them for you):
```
admin ALL=(root) NOPASSWD: /usr/local/bin/fw-agent mcp
admin ALL=(root) NOPASSWD: /usr/local/bin/fw-agent ^confirm [a-f0-9]{8,32}$
```
Then just ask, e.g. "allow NTP to ntp.global.net". The assistant shows you the plain-English change.

- **By default it can only propose.** You apply the change on the gateway with
  `fw-agent approve <id>`, check that things work, and answer the prompt.
- **With `chat_can_apply: true` in config.yaml** you say yes in the chat and the assistant applies
  the change. It then logs in to the gateway again over SSH and runs `fw-agent confirm <id>`. The
  gateway keeps the change only once it has seen that new login come through the firewall, so a
  change that cuts off admin access undoes itself. This relies on the assistant really asking you
  first. An assistant that can't run `ssh` itself (Claude Desktop) will ask you to run that
  command; if nobody does within 60 seconds, the change is undone.

### Status page
`https://<lan address>:8080/` has six pages, listed in the menu at the side:

- **Overview** says whether the firewall is working, with a red banner if it is off, its rules
  aren't loaded, a rollback needs attention, or SSH from the WAN side is no longer key-only. It
  also lists changes waiting for approval.
- **Firewall** lists everything that is let through: your allow rules, with every domain and
  address range behind each one (hover a built-in service's domain to see why it's needed), and
  port forwards from the internet.
- **Network** shows the devices on the LAN: DHCP reservations and current leases, matched by MAC
  address, and the local DNS names, each with a lookup link.
- **Activity** has three tabs: what the gateway has blocked per device, recent changes, and DNS
  lookups. DNS lookups show up to 100 queries from the past 15 minutes, with a notice when earlier
  log entries may be missing. Select a leased IP on the Network page to see that device's lookups.
- **Settings** shows how the gateway is set up. It never shows the password or any other secret.
- **Raw rules** shows exactly what is loaded in the running firewall, for the curious.

The addresses of the older pages (port forwarding, DHCP, DNS, blocked, history) still work and
show the matching new page.

It is view-only unless you turn on rule-set switching (see "Rule sets"); otherwise it has no buttons and can't change anything. It has one shared login (user
`admin`, the password you set with `fw-agent hash-password`); give it only to people who may see
what your network is allowed to reach. It's reachable only from the LAN unless you set
`wan_status_page: true`, and only by the address you connected to.

### Rule sets

A rule set is a named copy of your allow rules (what devices may reach on the internet). It does not
include port forwards, DHCP reservations or local DNS names. Save one by asking in chat, for
example "save the current rules as FR 1.5". You approve it like a change: in chat if
`chat_can_apply` is on, otherwise by running `fw-agent approve <id>` on the gateway. Saving or
deleting a set never changes the rules in force. You can also save a list of rules you describe, and delete a
set. Sets are files in `/var/lib/fwagent-sets`, and they survive `fw-agent reset`. "No rules (block
everything)" is built in and always there.

Switching is done on the status page's **Firewall** page, from a dropdown that previews the set.
It is off unless you set `status_page_can_switch_sets: true` in `config.yaml`.

**Warning:** with it on, anyone who knows the status page password can switch rule sets from any
address that can reach the page, including the WAN side if the page is open there. There is no one at
the command line to approve it. Leave it off unless you want that.

A switch takes effect at once. The gateway then checks that its rules are loaded, routing is on and
the DNS service is running; if not, the previous rules are put back. It refuses if the rules or the
set changed since the page was opened, or if gateway settings that change what the set's rules do
(for example `allow_quic`, or the MAC address of a device a rule names) changed since it was saved.
Such a set shows as "(save again first)" on the page and in `fw-agent status`; ask in chat to save
it again. Other settings changes, and `fw-agent init`, leave saved sets usable. Switches are in the
Activity page and can be undone like any change.

### DHCP reservations and local DNS in chat

Ask for a DHCP reservation, a static DNS record, or both in one change. For example, “Reserve the next low IP for the laptop using its wired MAC, and add a static DNS record for its hostname.” Review the proposed MAC, name and IPv4 address, then approve in chat. The assistant confirms through a fresh SSH login, checks the configured records and queries the gateway DNS server. The client receives its reservation when it obtains a new lease.

A reservation uses a single-label hostname. A static DNS record accepts a local hostname or a name under `home.arpa`. It can exist without a lease. Multiple names can point to one LAN IP. Removing an explicit DNS record leaves any independent DHCP-derived name in effect. Chat can change entries it manages. Existing devices in the owner's configuration remain visible in inventory.

**It is HTTPS only.** The gateway makes its own certificate the first time the page starts (valid
for 15 years, key readable by root only), so nothing is bought or renewed. Because nobody vouches
for a self-made certificate, your browser warns ("not secure" or "not trusted") the first time, and
may warn again later (when its remembered exception expires, or if you open the page by a different
address). Whenever it warns:

1. On the gateway, run `fw-agent status`. It prints the certificate's SHA-256 fingerprint.
2. In the browser warning, view the certificate and compare its SHA-256 fingerprint with that.
3. If they match, accept the certificate. If they don't, stop: you have not reached your gateway.

Plain `http://` no longer works. To make a new certificate, delete `/etc/fwagent/tls/` and run
`systemctl restart fwagent-web`; every browser will then warn once again.

## How domain rules work, and their limits

dnsmasq (the gateway's DNS server) checks every lookup a device makes. When the answer is for an
allowed domain, it adds that IP address to the rule's nftables set at that moment. Subdomains are
included (`googlevideo.com` covers `rr3---sn-abc.googlevideo.com`). Devices can't use any other DNS
server. An address stays allowed for 24 hours after it was last looked up.

What that means in practice:
- **A domain rule allows IP addresses.** Another site that shares an address with an allowed
  domain (common on large CDNs) is reachable too, for someone who knows how.
- **Be careful with domains where strangers control subdomains** (`github.io`, `amazonaws.com`):
  allowing the parent allows anything they publish under it.
- **DNS lookups themselves are not restricted,** so a determined person could tunnel data through DNS.
- **Rules for named devices match the device's hardware (MAC) address,** which a device can change.
  Phones that use a random MAC per network need that turned off for this network.
- **"Any address" rules also reach your internet router's admin page** on the WAN side.
- **Apps with hard-coded IP addresses** (no DNS lookup) need an IP-based rule.
- **IPv4 only on the LAN for now.**
- **The status page's certificate is self-made.** The connection is encrypted, but a browser can't
  tell on its own that it reached your gateway: compare the fingerprint once (see "Status page").

## Built-in services
`youtube`, `ntp`, `windows-update`, `apple-updates`, `spotify`, defined in `fwagent/services.py`.
These lists are best effort; the blocked-activity page shows what else a service tried to reach.
Add your own there, or just name domains in a request ("allow example.com on port 443").

## Files
| Path | What |
|---|---|
| `/etc/fwagent/config.yaml` | Your settings (the AI can't change it) |
| `/var/lib/fwagent/policy.json` | The current allow list |
| `/var/lib/fwagent-sets/` | Saved rule sets, one file each (kept by `reset`) |
| `/var/lib/fwagent/history.jsonl` | Every change; backups in `backups/` |
| `/etc/fwagent/fwagent.nft` | Generated nftables rules (loaded at boot) |
| `/etc/dnsmasq.d/fwagent.conf` | Generated DNS/DHCP config |
| `/var/log/fwagent-dns.log` | DNS lookups by LAN devices (kept 3 days) |

## Switching off and removing
`fw-agent off` removes the rules and stops routing; `fw-agent init` switches it back on.
To remove Agentic Router completely:
```
fw-agent off
systemctl disable --now fwagent-web fwagent-refresh.timer fwagent-firewall dnsmasq
rm -f /etc/dnsmasq.d/fwagent.conf /etc/systemd/system/fwagent-* /usr/local/bin/fw-agent /etc/logrotate.d/fwagent
rm -rf /opt/fwagent /etc/fwagent /var/lib/fwagent
systemctl unmask nftables; systemctl daemon-reload
```

### Starting over
`sudo fw-agent reset` puts the gateway back to how a new install leaves it. It asks you to type the
word `reset` first, and there is no way to skip that question.

It switches the firewall off (the same steps as `fw-agent off`), then deletes:
- all allow rules (but not saved rule sets), DHCP reservations, local DNS names and port forwards;
- the history of changes, the backups and any waiting proposals;
- the DNS lookup log.

It keeps `config.yaml`, the status page's certificate and password, and the API key. The DHCP
lease list is not touched.

Afterwards the firewall is off and the DNS and DHCP service is stopped, so LAN devices get no
internet access and no addresses until you run `sudo fw-agent init`. This cannot be undone.

It refuses while a change or a switch-on is waiting for confirmation, and when the records folder
(`/var/lib/fwagent`) holds files Agentic Router did not put there. If it is cut short (a power
cut, say), the gateway stays off, `fw-agent status` says the reset was not finished, and
`fw-agent init` refuses until you run `sudo fw-agent reset` again. An assistant cannot run it:
there is no chat tool for it, and it needs your sudo password.

## Tests
`pip install pytest && python -m pytest -q`


### Port Forwarding

Ask chat to list, create, update or remove an IPv4 port forward. For example, “Forward WAN UDP 5000 to 192.168.10.10 on port 6000.” Each mapping selects a protocol (TCP or UDP), WAN port, LAN IP address and destination port. TCP and UDP can use the same WAN port independently. To move a mapping to another WAN port or protocol, propose its removal and replacement together.

All sources reaching that WAN endpoint can connect. Give the LAN server a stable address and a return route through the gateway. TCP ports for gateway management and the website, and UDP 68 for WAN DHCP, are reserved. The read-only **Firewall** page lists configured mappings. Earlier RDP mappings appear as TCP forwards to destination port 3389.

## License

MIT. See [LICENSE](LICENSE).
