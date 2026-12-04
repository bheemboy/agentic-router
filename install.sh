#!/bin/sh
# Agentic Router installer for Debian 13 / Ubuntu 24.04+. Run as root from the unpacked folder:
#   sudo ./install.sh        (or, without sudo:  su -   then   sh ./install.sh)
# Safe to re-run (upgrades the code, keeps your config and rules).
# It does NOT switch the firewall or routing on: run "fw-agent init" afterwards, from the LAN side.
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

if [ "$(id -u)" -ne 0 ]; then echo "Run as root: sudo ./install.sh   (or: su -  first)"; exit 1; fi
SRC="$(cd "$(dirname "$0")" && pwd)"
ACTIVE=no
[ -e /var/lib/fwagent/init-confirmed ] && ACTIVE=yes

echo "==> Installing packages"
# Debian starts dnsmasq the moment its package is installed, with default settings that would
# answer the internet-side network. Tell the package system not to start it (policy-rc.d is
# Debian's standard way), and take that instruction away again when this script ends.
if ! dpkg -s dnsmasq >/dev/null 2>&1 && [ ! -e /usr/sbin/policy-rc.d ]; then
  printf '#!/bin/sh\ncase "$1" in dnsmasq|dnsmasq.service) exit 101;; esac\nexit 0\n' > /usr/sbin/policy-rc.d
  chmod 755 /usr/sbin/policy-rc.d
  trap 'rm -f /usr/sbin/policy-rc.d' EXIT
fi
apt-get update -q
DEBIAN_FRONTEND=noninteractive apt-get install -y -q nftables dnsutils dnsmasq conntrack sudo iproute2 openssl python3-venv python3-pip

if [ "$ACTIVE" = no ]; then
  # The dnsmasq package starts itself with default settings. Keep it off until "fw-agent init"
  # gives it the right config, so it never answers on the internet-side port.
  systemctl disable --now dnsmasq >/dev/null 2>&1 || true
fi
# Debian's own nftables service starts with "flush ruleset", which would wipe fwagent's rules
# if it were ever restarted. fwagent loads its own rules, so keep that service out of the way.
# (mask does not stop or flush anything.)
systemctl mask nftables.service >/dev/null 2>&1 || true

echo "==> Installing Agentic Router to /opt/fwagent"
mkdir -p /opt/fwagent
rm -rf /opt/fwagent/src
cp -r "$SRC" /opt/fwagent/src
[ -d /opt/fwagent/venv ] || python3 -m venv /opt/fwagent/venv
/opt/fwagent/venv/bin/pip install -q --upgrade pip
/opt/fwagent/venv/bin/pip install -q "/opt/fwagent/src[ai,mcp]"
install -m 0755 "$SRC/deploy/fw-agent-wrapper.sh" /usr/local/bin/fw-agent

echo "==> Config in /etc/fwagent"
mkdir -p /etc/fwagent /var/lib/fwagent /var/lib/fwagent-sets
chmod 700 /etc/fwagent /var/lib/fwagent /var/lib/fwagent-sets
if [ ! -f /etc/fwagent/config.yaml ]; then
  install -m 0600 "$SRC/config.example.yaml" /etc/fwagent/config.yaml
  echo "    Created /etc/fwagent/config.yaml: edit it before 'fw-agent init'."
fi
if [ ! -f /etc/fwagent/env ]; then
  printf '# Needed for plain-English commands on the command line\nANTHROPIC_API_KEY=\n' > /etc/fwagent/env
  chmod 600 /etc/fwagent/env
fi

# Routing is NOT switched on here. fwagent switches it on only after its rules are loaded
# (at "fw-agent init" and at every boot), so this machine never routes without a firewall.
rm -f /etc/sysctl.d/90-fwagent.conf

echo "==> Services"
install -m 0644 "$SRC/deploy/fwagent-firewall.service" /etc/systemd/system/
install -m 0644 "$SRC/deploy/fwagent-web.service" /etc/systemd/system/
install -m 0644 "$SRC/deploy/fwagent-refresh.service" /etc/systemd/system/
install -m 0644 "$SRC/deploy/fwagent-refresh.timer" /etc/systemd/system/
install -m 0644 "$SRC/deploy/logrotate-fwagent" /etc/logrotate.d/fwagent
# The DNS log lists every site LAN devices look up: readable by root, dnsmasq and admins only.
if [ ! -e /var/log/fwagent-dns.log ]; then
  install -m 0640 -o dnsmasq -g adm /dev/null /var/log/fwagent-dns.log 2>/dev/null \
    || install -m 0640 /dev/null /var/log/fwagent-dns.log
fi
systemctl daemon-reload
systemctl enable -q fwagent-firewall.service fwagent-web.service fwagent-refresh.timer
systemctl start fwagent-refresh.timer || true
# Restart the status page if it is running, so it never keeps serving the old code (try-restart
# leaves a stopped service stopped). This does not depend on the firewall being on.
systemctl try-restart fwagent-web.service || echo "    Note: the status page did not restart; see: systemctl status fwagent-web"

if [ "$ACTIVE" = yes ]; then
  echo "Updated. Existing gateway configuration and policy were preserved."
  echo "Check the current firewall state with: sudo fw-agent status"
  exit 0
fi

cat <<'EOT'

Installed. For first-time setup:
  1. Edit /etc/fwagent/config.yaml: your two port names (ip link), LAN address, devices.
  2. Give the LAN port its fixed address (see README, "Network setup").
  3. Set a password for the view-only status page:   fw-agent hash-password   (paste into config.yaml)
  4. Optional, for plain-English commands on the command line: put your key in /etc/fwagent/env
  5. From a computer plugged into the LAN port or the console, switch the firewall on:
        fw-agent init
     Not over the internet-side network, unless you have set up admin access from the WAN side
     first (README, "Admin access from the WAN side").
  6. Start the status page:   systemctl restart fwagent-web
EOT
