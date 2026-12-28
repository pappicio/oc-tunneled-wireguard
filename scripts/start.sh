#!/bin/sh
# OC Tunneled WireGuard - loader of the service (Python, standard library)
set -eu
PLUGIN_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
# shellcheck source=/dev/null
. "$PLUGIN_DIR/scripts/env.sh"
export OC_WG_DATA="$DATA_DIR"
exec "$PYTHON" "$PLUGIN_DIR/app/oc_wireguard.py"
