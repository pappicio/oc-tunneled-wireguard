#!/bin/sh
# Copies users, keys and settings of oc-wireguard from the printer, over SSH: the QR codes stay good.
#   sh scripts/copy-users.sh [IP of the printer] [--ask|--replace]      --replace: even if there are users here
set -eu
PLUGIN_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
# shellcheck source=/dev/null
. "$PLUGIN_DIR/scripts/env.sh"
[ "$TTY" = 1 ] || { say "ERROR: run this from a terminal."; exit 1; }
IP=""; MODE=""
for a; do case "$a" in --*) MODE="$a" ;; *) IP="$a" ;; esac; done
if [ -s "$DATA_DIR/peers" ] && [ "$MODE" != --replace ]; then
    say "There are users here already. To put those of the printer in their place: sh $PLUGIN_DIR/scripts/copy-users.sh --replace"; exit 1
fi
[ -n "$IP" ] || IP="$("$PYTHON" -I "$PLUGIN_DIR/scripts/oc_other.py" find 2>/dev/null)" || IP=""
[ -n "$IP" ] || { ask "IP address of the printer" ""; IP="$ANSWER"; }
case "$IP" in ''|-*|*[!A-Za-z0-9.-]*) say "ERROR: address not valid."; exit 1 ;; esac
say ""
say "Users and keys of the WireGuard of the printer ($IP) can be copied here over SSH: the QR codes stay good."
if [ "$MODE" = --ask ]; then
    ask "Copy them?" Y
    case "$ANSWER" in y|Y|yes|YES|Yes|s|S|si|SI|Si) ;; *) exit 0 ;; esac
fi
ask "SSH user name on the printer" root; U="$ANSWER"
case "$U" in ''|-*|*[!A-Za-z0-9._-]*) say "ERROR: user name not valid."; exit 1 ;; esac
umask 077
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
say "Connecting to $U@$IP. The password goes to ssh only and is not stored."
F=/usr/data/opencreator/oc_wireguard_data
ssh -l "$U" "$IP" "cat $F/config && echo ==== && cat $F/peers" < /dev/tty > "$T/all" 2> /dev/tty || true
grep -q '^srv_priv=.' "$T/all" || { say "WARNING: nothing copied. Run again: sh $PLUGIN_DIR/scripts/copy-users.sh"; exit 1; }
mkdir -p "$DATA_DIR"; chmod 700 "$DATA_DIR"
for f in config peers; do [ ! -s "$DATA_DIR/$f" ] || cp -p "$DATA_DIR/$f" "$DATA_DIR/$f.before"; done
sed '/^====$/,$d' "$T/all" > "$DATA_DIR/config.new"; sed '1,/^====$/d' "$T/all" > "$DATA_DIR/peers.new"
mv "$DATA_DIR/config.new" "$DATA_DIR/config"; mv "$DATA_DIR/peers.new" "$DATA_DIR/peers"
pkill -u "$(id -u)" -f "$PLUGIN_DIR/app/oc_wireguard.py" 2>/dev/null || true      # oc-plugin starts it again, with these
say "[OK] $(grep -c '|' "$DATA_DIR/peers" || true) users copied, with the admin login of the printer."
