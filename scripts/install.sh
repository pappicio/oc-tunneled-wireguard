#!/bin/sh
# OC Tunneled WireGuard - run by oc-plugin on the SBC.   install.sh [--update]
set -eu
PLUGIN_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
# shellcheck source=/dev/null
. "$PLUGIN_DIR/scripts/env.sh"
[ ! -d /usr/data/opencreator ] || { say "ERROR: this is the printer, and this plugin is for the SBC. There: oc-plugin install https://github.com/pappicio/oc-wireguard"; exit 1; }
[ "$(id -u)" != 0 ] || { say "ERROR: log in as the normal user (for example pi), not as root."; exit 1; }
"$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { say "ERROR: Python 3.8 or newer is needed."; exit 1; }
mkdir -p "$DATA_DIR"; chmod 700 "$DATA_DIR"

# Users and keys of the one on the printer, if this one has none: now, because that one must be removed
if [ "${1:-}" != --update ] && [ ! -s "$DATA_DIR/peers" ] && [ "$TTY" = 1 ] && command -v ssh >/dev/null 2>&1 &&
   IP="$("$PYTHON" -I "$PLUGIN_DIR/scripts/oc_other.py" has oc-wireguard 8792 2>/dev/null)"; then
    sh "$PLUGIN_DIR/scripts/copy-users.sh" "$IP" --ask || true
fi
sh "$PLUGIN_DIR/scripts/oc-side.sh" only oc-wireguard "OC WireGuard" 8792 "${1:-}"

say "[1/4] The printer and the SBC: mDNS, API Server, Mode Monitor"
sh "$PLUGIN_DIR/scripts/oc-peer.sh" sbc "${1:-}" || true

say "[2/4] What it needs: WireGuard, firewall"
NEED=""
command -v wg >/dev/null 2>&1 || NEED="$NEED wireguard-tools"
command -v iptables >/dev/null 2>&1 || NEED="$NEED iptables"
command -v ip >/dev/null 2>&1 || NEED="$NEED iproute2"
command -v sysctl >/dev/null 2>&1 || NEED="$NEED procps"
command -v modprobe >/dev/null 2>&1 || NEED="$NEED kmod"
packages() {
    command -v apt-get >/dev/null 2>&1 || { say "ERROR: apt-get not found. Install these by hand, then run this again: $1"; exit 1; }
    say ">>> installing $1 (sudo password if asked)"
    as_root "export DEBIAN_FRONTEND=noninteractive; apt-get install -y --no-install-recommends $1 || { apt-get update && apt-get install -y --no-install-recommends $1; }" ||
        { say "ERROR: not installed: $1"; exit 1; }
}
if [ -n "$NEED" ]; then packages "${NEED# }"; else say "All there already."; fi
# is WireGuard in this kernel? Tried for real; without it, wireguard-go does the same outside of the kernel
if [ ! -s "$DATA_DIR/sudo-rule" ] && [ ! -d /sys/class/net/ocwg0 ] && ! as_root "modprobe wireguard 2>/dev/null; ip link add dev ocwgtest type wireguard 2>/dev/null && ip link del dev ocwgtest"; then
    say "This kernel has no WireGuard: wireguard-go is used (a little slower)."
    command -v wireguard-go >/dev/null 2>&1 || packages wireguard-go
    as_root "modprobe tun 2>/dev/null; [ -c /dev/net/tun ]" || { say "ERROR: this kernel has neither WireGuard nor TUN: no VPN here. On the printer: oc-plugin install https://github.com/pappicio/oc-wireguard"; exit 1; }
fi

say "[3/4] Permission for the service (sudo password if asked)"
T2="$(mktemp)"
"$PYTHON" "$PLUGIN_DIR/app/oc_wireguard.py" --sudoers "$(id -un)" > "$T2"
# nothing to do, and no password, if it is the one already there
if cmp -s "$T2" "$DATA_DIR/sudo-rule" && sudo -n "$(command -v iptables)" -w -S INPUT >/dev/null 2>&1; then say "Already given."
else
  cp "$T2" "$DATA_DIR/sudo-rule"
  as_root "visudo -cf '$T2' >/dev/null 2>&1 || sed -i '/^Defaults/d' '$T2'; visudo -cf '$T2' >/dev/null && install -m 0440 -o root -g root '$T2' '$SUDOERS'" ||
    { rm -f "$T2" "$DATA_DIR/sudo-rule"; say "ERROR: sudo needs a password: run this again from a terminal."; exit 1; }
fi
rm -f "$T2"

# The half of oc-wireguard that was here only for the route: its route would go against this one
for OLD in oc-tunneled-wireguard-route; do
    [ ! -d "$(dirname "$PLUGIN_DIR")/$OLD" ] || oc-plugin remove "$OLD" || say "WARNING: remove it by hand: oc-plugin remove $OLD"
done

say "[4/4] Menu of Mainsail"
menu add
PORT="$(sed -n 's/^port=//p' "$DATA_DIR/config" 2>/dev/null || true)"; ME="$(ip -4 route get 192.168.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
say "Done. Page: http://${ME:-$MY_NAME}:8792/ (first visit: create the admin)"
say "Router: forward UDP ${PORT:-51820} to this SBC (${ME:-its IP}). If it went to the printer, change it."
