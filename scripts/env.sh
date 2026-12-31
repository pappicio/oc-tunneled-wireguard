#!/bin/sh
# Sourced by the other scripts: where things are on the SBC.
# shellcheck disable=SC2034
PLUGIN_DIR="${OC_PLUGIN_DIR:-$PLUGIN_DIR}"
PATH="$PATH:/usr/local/bin:/usr/sbin:/sbin"; export PATH          # the normal user of Debian has no sbin
export PYTHONDONTWRITEBYTECODE=1
PYTHON="$(command -v python3 || echo /usr/bin/python3)"
DATA_DIR="${OC_WG_DATA:-$HOME/printer_data/oc_wireguard_data}"
CONFIG_DIR="${OC_CONFIG_DIR:-$HOME/printer_data/config}"
SUDOERS=/etc/sudoers.d/oc-tunneled-wireguard-vpn
MY_NAME="$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)"
ICON="M12,1L3,5V11C3,16.55 6.84,21.74 12,23C17.16,21.74 21,16.55 21,11V5L12,1M12,7C13.4,7 14.8,8.1 14.8,9.5V11C15.4,11 16,11.6 16,12.3V15.8C16,16.4 15.4,17 14.7,17H9.2C8.6,17 8,16.4 8,15.7V12.2C8,11.6 8.6,11 9.2,11V9.5C9.2,8.1 10.6,7 12,7M12,8.2C11.2,8.2 10.5,8.7 10.5,9.5V11H13.5V9.5C13.5,8.7 12.8,8.2 12,8.2Z"
if ( : < /dev/tty > /dev/tty ) 2>/dev/null; then TTY=1; else TTY=0; fi
# oc-plugin shows the output of the scripts only at the end: what must be seen now goes to the terminal
say() { if [ "$TTY" = 1 ]; then printf '%s\n' "$*" > /dev/tty; [ ! -t 1 ] || return 0; fi; printf '%s\n' "$*"; }
ask() { printf '%s [%s]: ' "$1" "$2" > /dev/tty; ANSWER=""; read -r ANSWER < /dev/tty || ANSWER=""; [ -n "$ANSWER" ] || ANSWER="$2"; }
as_root() { if [ "$TTY" = 1 ]; then sudo sh -c "$1" < /dev/tty > /dev/tty 2>&1; else sudo -n sh -c "$1" 2>&1; fi; }
# the .local names do not work from the VPN: the IP of the settings, else the one of now
my_ip() {
    _ip="$(sed -n 's/^sbc_host=//p' "$DATA_DIR/config" 2>/dev/null | head -n 1)"
    [ -n "$_ip" ] || _ip="$(ip -4 route get 192.168.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)"
    echo "${_ip:-$MY_NAME}"
}
menu() { NAVI="$CONFIG_DIR/.theme/navi.json" OC_NAVI_HOST="$(my_ip)" "$PYTHON" -I "$PLUGIN_DIR/scripts/oc_navi.py" "$1" "OC WireGuard" 8792 "/" "$ICON" 93 || true; }
