#!/bin/sh
# Removes only what this plugin made: interface, firewall rules, sudo rule, menu entry and page on the touchscreen.
# Users, keys and settings stay, and so do the packages.
set -u
PLUGIN_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
# shellcheck source=/dev/null
. "$PLUGIN_DIR/scripts/env.sh"
export OC_WG_DATA="$DATA_DIR"
"$PYTHON" "$PLUGIN_DIR/app/oc_wireguard.py" --remove-page || true
"$PYTHON" "$PLUGIN_DIR/app/oc_wireguard.py" --down || true
menu remove
as_root "rm -f '$SUDOERS'" || say "WARNING: remove by hand: $SUDOERS"
echo "VPN stopped. Users, keys and settings kept in $DATA_DIR"
exit 0
