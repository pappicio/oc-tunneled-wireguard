#!/usr/bin/env python3
"""OC Tunneled WireGuard: the WireGuard server of the printer, on the SBC. The twin of oc-wireguard (C, on the Creator 5): the same
pages, users, roles and files, so config and peers can be copied from one to the other and the QR codes stay good.

It runs as the normal user. What needs root goes through sudo, only the commands in ROOT (see --sudoers): nothing is ever put
into a command line, the configuration and the firewall rules are read from the standard input.

  oc_wireguard.py                  the service
  oc_wireguard.py --sudoers USER   the rule for /etc/sudoers.d
  oc_wireguard.py --down           interface and firewall rules away
  oc_wireguard.py --remove-page    the page on the touchscreen away"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True      # the folder is a git checkout
from net import resolve  # noqa: E402

VERSION = "0.7.2"
IFACE = "ocwg0"                 # not wg0: that may be another VPN of the user
NET = "10.87.92."
PORT = int(os.environ.get("OC_WG_PORT") or 8792)
SCREEN_PORT = 8085              # touchscreen-server, on the Creator
DATA = os.environ.get("OC_WG_DATA") or os.path.expanduser("~/printer_data/oc_wireguard_data")
WEB = os.path.join(os.path.dirname(HERE), "web")
MONITOR = os.environ.get("OC_MODE_MONITOR") or "http://127.0.0.1:8765"
MONITOR_CONFIG = os.environ.get("OC_MODE_CONFIG") or os.path.expanduser("~/printer_data/config/config.json")
LOCAL_MOONRAKER = os.environ.get("OC_LOCAL_MOONRAKER") or "http://127.0.0.1:7125"
API_PORT = int(os.environ.get("OC_PRINTER_API_PORT") or 8765)
NO_NAT = os.environ.get("OC_WG_NO_NAT") == "1"          # tests
MAX_USERS, MAX_BODY, SESSION, SESSIONS = 64, 16384, 24 * 3600, 8
ROLES = ("viewer", "operator", "full", "admin")
VIEWER, OPERATOR, FULL, ADMIN = range(4)
MODULES = ("wireguard", "udp_tunnel", "ip6_udp_tunnel", "libchacha20poly1305", "chacha_neon", "poly1305_neon", "poly1305_arm64",
           "libchacha", "libpoly1305", "curve25519_neon", "libcurve25519", "libcurve25519_generic", "chacha20poly1305")
STOP = threading.Event()
LOCK = threading.RLock()        # users, settings, sessions and the interface


def log(text):
    print("[oc-wireguard %s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), text), flush=True)


# ---------------------------------------------------------------- what needs root

def which(name):
    for folder in ("/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"):
        if os.access(os.path.join(folder, name), os.X_OK):
            return os.path.join(folder, name)
    return None


def hook(way, chain, direction, to, table=()):
    return list(table) + [way, chain] + (["1"] if way == "-I" else []) + list(direction) + ["-j", to]


HOOKS = (("INPUT", ("-i", IFACE), "OCWG_IN", ()), ("FORWARD", ("-i", IFACE), "OCWG_FWD", ()), ("FORWARD", ("-o", IFACE), "OCWG_BACK", ()),
         ("POSTROUTING", ("-s", NET + "0/24"), "OCWG_NAT", ("-t", "nat")))
TABLES = ("iptables", "iptables-legacy")
ROOT = {
    "module": ("modprobe", "wireguard"),
    "add": ("ip", "link", "add", "dev", IFACE, "type", "wireguard"),
    "go": ("wireguard-go", IFACE),              # a kernel without WireGuard
    "del": ("ip", "link", "del", "dev", IFACE),
    "address": ("ip", "address", "replace", NET + "1/24", "dev", IFACE),
    "up": ("ip", "link", "set", "dev", IFACE, "mtu", "1420", "up"),
    "show": ("wg", "show", IFACE, "dump"),
    "sync": ("wg", "syncconf", IFACE, "/dev/stdin"),
    "forward": ("sysctl", "-q", "-w", "net.ipv4.ip_forward=1"),
}
for _t in TABLES:
    ROOT[_t] = (_t, "-w", "-S", "INPUT")
    ROOT[_t + " rules"] = (_t + "-restore", "-w", "--noflush")
    for _chain, _dir, _to, _table in HOOKS:
        for _way in ("-C", "-I", "-D"):
            ROOT["%s %s %s" % (_t, _way, _to)] = (_t, "-w", *hook(_way, _chain, _dir, _to, _table))
    for _to in ("OCWG_IN", "OCWG_FWD", "OCWG_BACK", "OCWG_NAT"):
        for _way in ("-F", "-X"):
            ROOT["%s %s %s" % (_t, _way, _to)] = (_t, "-w", *(("-t", "nat") if _to == "OCWG_NAT" else ()), _way, _to)


def sudoers(user):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", user):
        raise SystemExit("user name not valid")
    lines = []
    for command in ROOT.values():
        path = which(command[0])
        if path:
            lines.append(" ".join([path] + [re.sub(r"([,:=\\])", r"\\\1", x) for x in command[1:]]))
    return ("# oc-tunneled-wireguard: the only commands of its service that run as root\nCmnd_Alias OCWG = \\\n    %s\n"
            "Defaults!OCWG !syslog, !pam_session\n%s ALL=(root) NOPASSWD: OCWG\n" % (", \\\n    ".join(dict.fromkeys(lines)), user))


def root(what, text=None, quiet=False):
    """(done, what it wrote)"""
    path = which(ROOT[what][0])
    if not path:
        return False, ROOT[what][0] + " is not installed"
    out = subprocess.DEVNULL if what == "go" else subprocess.PIPE       # it goes on in the background
    try:
        r = subprocess.run(([] if os.getuid() == 0 else ["sudo", "-n"]) + [path, *ROOT[what][1:]], input=text, stdout=out,
                           stderr=out if what == "go" else subprocess.STDOUT, universal_newlines=True, timeout=20,
                           **({"stdin": subprocess.DEVNULL} if text is None else {}))
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    if r.returncode and not quiet:
        log("%s: %s" % (" ".join(ROOT[what]), (r.stdout or "").strip()[:300]))
    return r.returncode == 0, r.stdout or ""


def tool(*args, text=None):
    r = subprocess.run([which("wg") or "wg", *args], input=text, stdout=subprocess.PIPE, universal_newlines=True, timeout=10, check=True)
    return r.stdout.strip()


# ---------------------------------------------------------------- settings and users, in the same files as on the Creator

class Failed(Exception):
    pass


CFG = {"port": 51820, "enabled": 1, "endpoint": "", "dns": "", "sbc_host": "", "soc_ip": "", "srv_priv": "",
       "admin_user": "", "admin_salt": "", "admin_hash": ""}


class User:
    def __init__(self, ident, name, pub, priv, created, role, off=False):
        self.id, self.name, self.pub, self.priv, self.created, self.role, self.off = ident, name, pub, priv, created, role, off
        self.rx = self.tx = self.hs = 0
        self.rx_at, self.seen, self.first, self.live, self.endpoint = 0.0, False, False, False, ""

    @property
    def ip(self):
        return NET + str(self.id)


USERS = []


def write(name, text):
    path = os.path.join(DATA, name)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def save_config():
    write("config", "".join("%s=%s\n" % x for x in CFG.items()))


def save_users():
    write("peers", "".join("%d|%s|%s|%s|%d|%s|%s\n" % (u.id, u.name, u.pub, u.priv, u.created, ROLES[u.role], "off" if u.off else "on") for u in USERS))


def lines(name):
    try:
        with open(os.path.join(DATA, name), encoding="utf-8") as f:
            return f.read().splitlines()
    except OSError:
        return []


def load():
    for line in lines("config"):
        key, _, value = line.partition("=")
        if key in CFG:
            CFG[key] = (int(value) if value.isdigit() else 0) if key in ("port", "enabled") else value
    if not 1 <= CFG["port"] <= 65535:
        CFG["port"] = 51820
    if not CFG["srv_priv"]:
        CFG["srv_priv"] = tool("genkey")
        save_config()
        log("server key made")
    USERS.clear()
    for line in lines("peers"):
        f = line.split("|")
        if len(f) < 5 or not f[0].isdigit() or not 2 <= int(f[0]) <= 254 or len(USERS) >= MAX_USERS or find(int(f[0])):
            continue
        role = f[5] if len(f) > 5 else "admin"
        USERS.append(User(int(f[0]), f[1], f[2], f[3], int(f[4]) if f[4].isdigit() else 0, ROLES.index(role) if role in ROLES else VIEWER,
                          len(f) > 6 and f[6] == "off"))


def find(ident):
    return next((u for u in USERS if u.id == ident), None)


# ---------------------------------------------------------------- the interface

class Vpn:
    error, tables, fw_ok, fw_msg, nat, route, checked = "", None, False, "", False, False, 0.0

    def there(self):
        return os.path.isdir("/sys/class/net/" + IFACE)

    def fail(self, text):
        self.error = text.strip()[:300]
        log(self.error)
        raise Failed(self.error)

    def do(self, what, text=None):
        done, said = root(what, text)
        if not done:
            self.fail("%s: %s" % (" ".join(ROOT[what][:3]), said.strip()))

    def conf(self):
        out = ["[Interface]", "PrivateKey = " + CFG["srv_priv"], "ListenPort = %d" % CFG["port"]]
        for u in USERS:
            if not u.off:
                out += ["", "[Peer]", "PublicKey = " + u.pub, "AllowedIPs = %s/32" % u.ip]
        return "\n".join(out) + "\n"

    def apply(self):
        """As the settings say. Who is connected and has not changed stays connected."""
        if not CFG["enabled"]:
            if self.there():
                root("del")
            self.error = ""
            return
        if not self.there():
            root("module", quiet=True)
            if not root("add", quiet=True)[0]:
                log("no WireGuard in the kernel: wireguard-go")
                if not root("go")[0] or not self.wait():
                    self.fail("no WireGuard here: neither in the kernel nor as wireguard-go")
        self.do("sync", self.conf())
        self.do("address")
        self.do("up")
        root("forward")
        self.error = ""
        self.firewall()

    def wait(self):
        for _ in range(30):
            if self.there():
                return True
            time.sleep(0.1)
        return False

    def users(self):
        """Users changed: only the differences reach the interface."""
        if CFG["enabled"]:
            if self.there():
                self.do("sync", self.conf())
                self.firewall()
            else:
                self.apply()

    def firewall(self):
        """viewer, operator: this page. full: also Mainsail and Moonraker, here and on the Creator, and the screen of the Creator.
        admin: everything. Only for what comes from the VPN, in chains of our own. Towards the LAN the VPN has the address of
        this SBC: the Creator needs no route back."""
        self.checked = time.monotonic()
        if not self.tables:
            self.tables = next((t for t in TABLES if root(t, quiet=True)[0]), None)
        if not self.tables:
            return self.no_firewall("iptables does not work")
        creator, enter, forward = CFG["soc_ip"], ["-A OCWG_IN -p icmp -j ACCEPT"], []
        for u in USERS:
            if u.off:
                continue
            if u.role == ADMIN:
                enter.append("-A OCWG_IN -s %s -j ACCEPT" % u.ip)
                forward.append("-A OCWG_FWD -s %s -j ACCEPT" % u.ip)
                continue
            for port in (PORT, 80, 7125) if u.role == FULL else (PORT,):
                enter.append("-A OCWG_IN -s %s -p tcp --dport %d -j ACCEPT" % (u.ip, port))
            if u.role == FULL and creator:
                forward += ["-A OCWG_FWD -s %s -d %s -p tcp --dport %d -j ACCEPT" % (u.ip, creator, port) for port in (80, 7125, SCREEN_PORT)]
        for deny in ("REJECT", "DROP"):
            text = "\n".join(["*filter", ":OCWG_IN - [0:0]", ":OCWG_FWD - [0:0]", ":OCWG_BACK - [0:0]", *enter, "-A OCWG_IN -j " + deny, *forward,
                              "-A OCWG_FWD -j " + deny, "-A OCWG_BACK -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", "COMMIT", ""])
            if root(self.tables + " rules", text, quiet=deny == "REJECT")[0]:
                break
        else:
            return self.no_firewall("some rules were refused (see log)")
        self.nat = not NO_NAT and root(self.tables + " rules", "*nat\n:OCWG_NAT - [0:0]\n-A OCWG_NAT ! -o %s -j MASQUERADE\nCOMMIT\n" % IFACE)[0]
        if not self.hooks():
            return self.no_firewall("some rules were refused (see log)")
        if not self.fw_ok:
            log("firewall on (%s)%s" % (self.tables, "" if self.nat else ", without NAT: the Creator is asked for a route"))
        self.fw_ok, self.fw_msg = True, ""
        if not self.nat:
            threading.Thread(target=self.ask_route, args=("on",), daemon=True).start()

    def ask_route(self, what):
        """A kernel without NAT: the API Server of the Creator puts there the way back to the VPN, through this SBC. Asked again
        every minute, because it is lost when the printer restarts."""
        from happyscreen import ask
        ip, had = PRINTER.ip(), self.route
        try:
            self.route = bool(ip) and ask(ip, API_PORT, "cmd/oc-wg-route", what.encode() + b"\n").get("success") is True
        except (OSError, ValueError):
            self.route = False
        if self.route != had:
            log("route on the Creator: " + (what if self.route else "not there (printer off, or API Server older than 1.30.1)"))

    def hooks(self):
        ok = True
        for _, _, to, _ in HOOKS:
            if to == "OCWG_NAT" and not self.nat:
                continue
            if not root("%s -C %s" % (self.tables, to), quiet=True)[0]:
                ok = root("%s -I %s" % (self.tables, to))[0] and ok
        return ok

    def no_firewall(self, why):
        self.fw_ok, self.fw_msg = False, why
        log("firewall: " + why)

    def watch(self):
        """Once a minute: the interface is there and nobody flushed the rules."""
        if not CFG["enabled"] or time.monotonic() - self.checked < 60:
            return
        self.checked = time.monotonic()
        if not self.there():
            log("the interface is gone, making it again")
            self.apply()
        elif not self.fw_ok:
            self.firewall()
        else:
            self.hooks()
            if not self.nat:
                threading.Thread(target=self.ask_route, args=("on",), daemon=True).start()

    def look(self):
        """Who is connected: received bytes grew in the last 40 s (the clients have a 25 s keepalive). Until they grow the first
        time in front of us, a recent handshake will do. True if the interface answers."""
        done, said = root("show", quiet=True) if CFG["enabled"] and self.there() else (False, "")
        now, clock, seen = time.monotonic(), time.time(), {}
        for line in said.splitlines()[1:] if done else ():
            f = line.split("\t")
            if len(f) >= 8:
                seen[f[0]] = f
        for u in USERS:
            f = seen.get(u.pub)
            if not f:
                u.seen = u.live = False
                u.rx = u.tx = 0
                u.endpoint = ""
                continue
            hs, rx, u.tx, u.endpoint = int(f[4]), int(f[5]), int(f[6]), "" if f[2] == "(none)" else f[2]
            if not u.seen:
                u.seen = u.first = True
                u.rx_at = now
            elif rx != u.rx:
                u.first, u.rx_at = False, now
            u.rx, u.hs = rx, hs or u.hs
            u.live = hs > 0 and now - u.rx_at < 40 and (not u.first or clock - hs < 150)
        return done

    def down(self):
        for t in TABLES:
            if not root(t, quiet=True)[0]:
                continue
            for _, _, to, _ in HOOKS:
                while root("%s -D %s" % (t, to), quiet=True)[0]:
                    pass
                for way in ("-F", "-X"):
                    root("%s %s %s" % (t, way, to), quiet=True)
        if self.there():
            root("del")


VPN = Vpn()


def switch(user, on):
    if user.off != on:
        return
    user.off, user.seen, user.live = not on, False, False
    save_users()
    log("user '%s' %s" % (user.name, "enabled" if on else "disabled"))
    VPN.users()


# ---------------------------------------------------------------- the printer

class Printer:
    """Moonraker: the one of this SBC in tunneled mode, the one of the Creator in SoC mode. The Mode Monitor knows which."""

    def __init__(self):
        self.now, self.asked, self.looked = "tunneled", -9e9, -9e9

    def mode(self):
        if time.monotonic() - self.asked >= 5:
            self.asked = time.monotonic()
            try:
                with urllib.request.urlopen(MONITOR + "/status", timeout=2) as r:
                    self.now = {b"on": "tunneled", b"off": "soc"}.get(r.read(16).strip(), self.now)
            except (OSError, ValueError):
                pass
        return self.now

    def ip(self):
        """The setting. While it is empty: the one of the Mode Monitor, else the name; once found it is kept."""
        if CFG["soc_ip"] or time.monotonic() - self.looked < 30:
            return CFG["soc_ip"]
        self.looked = time.monotonic()
        try:
            with open(MONITOR_CONFIG, encoding="utf-8") as f:
                found = resolve(str(json.load(f).get("creator_ip") or ""))
        except (OSError, ValueError, AttributeError):
            found = None
        found = found or resolve("opencreatorsoc.local")
        if found and not found.startswith("127."):
            with LOCK:
                CFG["soc_ip"] = found
                save_config()
            log("Creator 5 at %s, saved" % found)
        return CFG["soc_ip"]

    @staticmethod
    def screen(ip):
        """The name of the touchscreen program in use, from the API Server of the Creator."""
        try:
            with urllib.request.urlopen("http://%s:%d/api/dashboard" % (ip, API_PORT), timeout=3) as r:
                name = re.search(rb'"screen":\s*"([a-z]+)', r.read(256 * 1024))
            return {b"happy": "HappyScreen", b"happyscreen": "HappyScreen", b"grumpy": "GrumpyScreen", b"grumpyscreen": "GrumpyScreen",
                    b"helix": "HelixScreen", b"helixscreen": "HelixScreen"}.get(name and name.group(1), "")
        except (OSError, ValueError):
            return ""

    def moonraker(self):
        if self.mode() == "tunneled":
            return LOCAL_MOONRAKER
        ip = self.ip()
        return "http://%s:7125" % ip if ip else ""

    def get(self, path, method="GET", timeout=6):
        base = self.moonraker()
        if not base:
            raise OSError("no printer")
        request = urllib.request.Request(base + path, method=method, data=b"" if method == "POST" else None)
        with urllib.request.urlopen(request, timeout=timeout) as r:
            return r.read(1024 * 1024 + 1)

    def json(self, path):
        try:
            return json.loads(self.get(path))
        except (OSError, ValueError):
            return None


PRINTER = Printer()


def lan_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((CFG["soc_ip"] or "192.168.1.1", 9))
        ip = s.getsockname()[0]
        return "" if ip.startswith(("127.", NET)) else ip
    except OSError:
        return ""
    finally:
        s.close()


def own_ip():
    return CFG["sbc_host"] or lan_ip()


def endpoint():
    e = CFG["endpoint"]
    return e if not e or ":" in e else "%s:%d" % (e, CFG["port"])


def port_open(ip, port):
    try:
        with socket.create_connection((ip, port), timeout=0.4):
            return True
    except OSError:
        return False


def client_conf(u):
    allowed = [NET + "0/24"] + ["%s/32" % ip for ip in dict.fromkeys((CFG["soc_ip"], own_ip())) if ip]
    return ("[Interface]\nPrivateKey = %s\nAddress = %s/32\n%s\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n"
            % (u.priv, u.ip, "DNS = %s\n" % CFG["dns"] if CFG["dns"] else "", tool("pubkey", text=CFG["srv_priv"] + "\n"), endpoint(), ", ".join(allowed)))


def qr_svg(text):
    import qrcodegen
    qr = qrcodegen.QrCode.encode_text(text, qrcodegen.QrCode.Ecc.LOW)
    n, border = qr.get_size(), 4
    dots = "".join("M%d,%dh1v1h-1z" % (x + border, y + border) for y in range(n) for x in range(n) if qr.get_module(x, y))
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="100%%" height="100%%" fill="#fff"/>'
            '<path fill="#000" d="%s"/></svg>' % (n + 2 * border, n + 2 * border, dots))


def number(path, key):
    try:
        with open(path, encoding="ascii", errors="replace") as f:
            return next((int(line.split()[1]) for line in f if line.startswith(key)), -1)
    except OSError:
        return -1


def modules_bytes():
    try:
        with open("/proc/modules", encoding="ascii") as f:
            return sum(int(x[1]) for x in map(str.split, f) if x[0] in MODULES)
    except OSError:
        return -1


# ---------------------------------------------------------------- the login

LOGINS = {}


def hash_pw(salt, password):
    d = hashlib.sha256((salt + password).encode()).digest()
    for _ in range(4999):
        d = hashlib.sha256(d + salt.encode()).digest()
    return d.hex()


def new_session():
    now = time.time()
    for token in [t for t, end in LOGINS.items() if end <= now]:
        del LOGINS[token]
    while len(LOGINS) >= SESSIONS:
        del LOGINS[min(LOGINS, key=LOGINS.get)]
    token = secrets.token_hex(16)
    LOGINS[token] = now + SESSION
    return token


def same(a, b):
    return hmac.compare_digest(a.encode(), b.encode())


def chars(text, extra, most):
    return len(text) <= most and all(c.isascii() and c.isalnum() or c in extra for c in text)


def is_ip(text):
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- the web page

class Refuse(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


class Handler(BaseHTTPRequestHandler):
    protocol_version, server_version, sys_version, timeout = "HTTP/1.1", "OCWireGuard", "", 8

    def log_message(self, *args):
        pass

    def out(self, body, code=200, kind="application/json", **headers):
        body = json.dumps(body).encode() if isinstance(body, (dict, list)) else body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for name, value in dict({"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store", "Connection": "close"},
                                **{k.replace("_", "-"): v for k, v in headers.items()}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        self.serve("GET", b"")

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            size = -1
        if not 0 <= size <= MAX_BODY:
            return self.out({"error": "bad request"}, 400)
        self.serve("POST", self.rfile.read(size))

    def serve(self, method, body):
        path, _, query = self.path.partition("?")
        self.ip, self.body = self.client_address[0], body
        self.ip = self.ip[7:] if self.ip.startswith("::ffff:") else self.ip
        self.ask = dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
        self.vpn = self.ip.startswith(NET)
        self.user = find(int(self.ip[len(NET):])) if self.vpn else None
        # "admin" for the LAN too: the management page still needs the login
        self.role = ADMIN if not self.vpn else self.user.role if self.user else VIEWER
        cookie = re.search(r"\bocwg=([0-9a-f]{32})\b", self.headers.get("Cookie") or "")
        self.token = cookie.group(1) if cookie else ""
        try:
            self.route(method, path)
        except Refuse as e:
            self.out({"error": str(e)}, e.code)
        except Failed as e:
            self.out({"error": str(e)}, 500)
        except (BrokenPipeError, ConnectionError, socket.timeout):
            pass
        except Exception as e:
            log("%s %s: %s: %s" % (method, path, type(e).__name__, e))
            try:
                self.out({"error": "internal error"}, 500)
            except OSError:
                pass

    @property
    def form(self):
        return dict(urllib.parse.parse_qsl(self.body.decode("utf-8", "replace"), keep_blank_values=True))

    def logged(self):
        with LOCK:
            if LOGINS.get(self.token, 0) > time.time():
                LOGINS[self.token] = time.time() + SESSION
                return True
        return False

    def can_act(self):
        return self.role >= OPERATOR if self.user else not self.vpn and self.logged()

    def file(self, name):
        with open(os.path.join(WEB, name), "rb") as f:
            self.out(f.read(), kind="text/html; charset=utf-8")

    def route(self, method, path):
        what = getattr(self, "%s_%s" % (method.lower(), path.strip("/").replace("/", "_")), None) if re.fullmatch(r"/api/[a-z/]+", path) else None
        if method == "GET" and path == "/":
            return self.file("index.html" if self.role == ADMIN else "live.html")
        if method == "GET" and path in ("/admin", "/index.html"):
            if self.role != ADMIN:
                return self.out("forbidden", 403, "text/plain")
            return self.file("index.html")
        if method == "GET" and path == "/live":
            return self.file("live.html")
        if path in ("/api/me", "/api/live", "/api/snapshot", "/api/thumb") and what:
            return what()
        if path in ("/api/act", "/api/history", "/api/reprint"):
            if not self.can_act():
                raise Refuse(403, "forbidden")
        elif path.startswith("/api/"):
            # never for the viewers and operators of the VPN, not even with a password
            if self.role != ADMIN:
                raise Refuse(403, "forbidden")
            if path not in ("/api/whoami", "/api/setup", "/api/login", "/api/logout") and not self.logged():
                raise Refuse(401, "login required")
        else:
            return self.out("not found", 404, "text/plain")
        if not what:
            raise Refuse(404, "unknown endpoint")
        what()

    # ---- the login

    def get_api_whoami(self):
        self.out({"setup": not CFG["admin_hash"], "logged": self.logged(), "mode": PRINTER.mode(), "version": VERSION, "side": "sbc"})

    def enter(self):
        with LOCK:
            token = new_session()
        self.out({"ok": True}, Set_Cookie="ocwg=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d" % (token, SESSION))

    @staticmethod
    def set_admin(user, password):
        if not user or not chars(user, "._-", 32):
            raise Refuse(400, "invalid user (letters, digits, . _ -)")
        if not 6 <= len(password) <= 64:
            raise Refuse(400, "password must be 6 to 64 characters")
        CFG["admin_user"], CFG["admin_salt"] = user, secrets.token_hex(16)
        CFG["admin_hash"] = hash_pw(CFG["admin_salt"], password)
        save_config()

    def post_api_setup(self):
        with LOCK:
            if CFG["admin_hash"]:
                raise Refuse(403, "admin already configured")
            self.set_admin(self.form.get("user", ""), self.form.get("pass", ""))
        log("admin '%s' created from %s" % (CFG["admin_user"], self.ip))
        self.enter()

    def post_api_login(self):
        f = self.form
        if CFG["admin_hash"] and same(f.get("user", ""), CFG["admin_user"]) & same(hash_pw(CFG["admin_salt"], f.get("pass", "")), CFG["admin_hash"]):
            log("login ok from " + self.ip)
            return self.enter()
        log("login FAILED from " + self.ip)
        with SLOW:                      # one wrong password a second, whoever asks
            time.sleep(1)
        raise Refuse(401, "wrong user or password")

    def post_api_logout(self):
        with LOCK:
            LOGINS.pop(self.token, None)
        self.out({"ok": True}, Set_Cookie="ocwg=; Path=/; Max-Age=0")

    def post_api_password(self):
        f = self.form
        if not same(hash_pw(CFG["admin_salt"], f.get("old", "")), CFG["admin_hash"]):
            time.sleep(1)
            raise Refuse(403, "current password is wrong")
        with LOCK:
            self.set_admin(f.get("user") or CFG["admin_user"], f.get("new", ""))
        self.out({"ok": "credentials updated"})

    # ---- the users

    def get_api_status(self):
        with LOCK:
            up = VPN.look()
            self.out({
                "version": VERSION, "mode": PRINTER.mode(), "enabled": bool(CFG["enabled"]), "up": up, "port": CFG["port"], "endpoint": CFG["endpoint"],
                "endpoint_eff": endpoint(), "lan_ip": lan_ip(), "dns": CFG["dns"], "sbc_host": CFG["sbc_host"], "soc_ip": PRINTER.ip(), "sbc_ip": own_ip(),
                "admin_user": CFG["admin_user"], "error": VPN.error, "firewall": VPN.fw_ok, "fw_msg": VPN.fw_msg, "nat": VPN.nat or VPN.route or not CFG["enabled"],
                "net": NET + "0/24",
                "ram": {"modules": modules_bytes(), "daemon_kb": number("/proc/self/status", "VmRSS:"), "avail_kb": number("/proc/meminfo", "MemAvailable:")},
                "peers": [{"id": u.id, "ip": u.ip, "name": u.name, "role": ROLES[u.role], "on": not u.off, "connected": u.live, "created": u.created,
                           "handshake": u.hs, "rx": u.rx, "tx": u.tx, "endpoint": u.endpoint} for u in USERS],
                "you": self.user.id if self.user else 0, "now": int(time.time())})

    def post_api_settings(self):
        f = self.form
        port, end, dns, soc, sbc = (f.get(k, "") for k in ("port", "endpoint", "dns", "soc_ip", "sbc_host"))
        for wrong, why in ((not port.isdigit() or not 1 <= int(port) <= 65535, "invalid port"),
                           (not end, "endpoint required (public IP or DDNS)"),
                           (not chars(end, ".-:", 120), "invalid endpoint (host or host:port)"), (not chars(dns, ".,: ", 60), "invalid DNS"),
                           (soc and not is_ip(soc), "invalid SoC IP"), (sbc and not is_ip(sbc), "invalid SBC IP")):
            if wrong:
                raise Refuse(400, why)
        with LOCK:
            CFG.update(port=int(port), endpoint=end, dns=dns, soc_ip=soc, sbc_host=sbc, enabled=int(f.get("enabled") == "1"))
            PRINTER.looked = -9e9
            save_config()
            VPN.apply()
        self.out({"ok": "settings applied"})

    def one(self, ident):
        u = find(int(ident)) if str(ident).isascii() and str(ident).isdigit() else None
        if not u:
            raise Refuse(404, "user not found")
        return u

    def post_api_peer_add(self):
        name, role = self.form.get("name", ""), self.form.get("role", "")
        if not name or not chars(name, " ._-", 32):
            raise Refuse(400, "invalid name (max 32: letters, digits, space . _ -)")
        with LOCK:
            if len(USERS) >= MAX_USERS:
                raise Refuse(400, "too many users")
            ident = next(i for i in range(2, 255) if not find(i))
            priv = tool("genkey")
            USERS.append(User(ident, name, tool("pubkey", text=priv + "\n"), priv, int(time.time()), ROLES.index(role) if role in ROLES else VIEWER))
            save_users()
            log("user '%s' added (%s%d)" % (name, NET, ident))
            try:
                VPN.users()
            except Failed:
                pass                    # the page shows it
            SCREEN.added(ident)
        self.out({"ok": True, "id": ident})

    def post_api_peer_del(self):
        with LOCK:
            u = self.one(self.form.get("id"))
            USERS.remove(u)
            save_users()
            log("user '%s' removed" % u.name)
            SCREEN.gone(u.id)
            VPN.users()
        self.out({"ok": "user deleted"})

    def post_api_peer_role(self):
        with LOCK:
            u, role = self.one(self.form.get("id")), self.form.get("role")
            if role not in ROLES:
                raise Refuse(400, "invalid role")
            u.role = ROLES.index(role)
            save_users()
            log("user '%s' is now %s" % (u.name, role))
            if CFG["enabled"]:
                VPN.firewall()
        self.out({"ok": "role updated"})

    def post_api_peer_enable(self):
        with LOCK:
            u, on = self.one(self.form.get("id")), self.form.get("on")
            if on not in ("0", "1"):
                raise Refuse(400, "on or off?")
            switch(u, on == "1")
        self.out({"ok": "user enabled" if on == "1" else "user disabled"})

    def conf(self):
        with LOCK:
            u = self.one(self.ask.get("id"))
            if not CFG["endpoint"]:
                raise Refuse(400, "set the public endpoint first")
            return u, client_conf(u)

    def get_api_peer_conf(self):
        u, text = self.conf()
        name = re.sub(r"[^A-Za-z0-9_-]", "_", u.name) or "peer"
        self.out(text, kind="text/plain; charset=utf-8", Content_Disposition='attachment; filename="%s.conf"' % name)

    def get_api_peer_qr(self):
        self.out(qr_svg(self.conf()[1]), kind="image/svg+xml")

    # ---- the page on the touchscreen

    def get_api_screen(self):
        self.out(SCREEN.choice())

    def post_api_screen(self):
        try:
            data = json.loads(self.body)
            self.out(SCREEN.for_web(SCREEN.set(data if isinstance(data, dict) else {})))
        except ValueError as e:
            raise Refuse(400, str(e))

    # ---- live: for everybody, and what the operators can do

    def get_api_me(self):
        mode, creator, own = PRINTER.mode(), PRINTER.ip(), own_ip()
        full = self.role >= FULL
        mainsail = own if mode == "tunneled" else creator
        screen = "http://%s:%d/" % (creator, SCREEN_PORT) if full and creator and port_open(creator, SCREEN_PORT) else ""
        self.out({"version": VERSION, "mode": mode, "role": ROLES[self.role], "vpn": bool(self.user), "name": self.user.name if self.user else "",
                  "mainsail": "http://%s/" % mainsail if full and mainsail else "", "screen": screen, "screen_name": PRINTER.screen(creator) if screen else "", "can_act": self.can_act()})

    def get_api_live(self):
        self.out({"mode": PRINTER.mode(), "moonraker": PRINTER.moonraker(), "webcams": PRINTER.json("/server/webcams/list"), "objects": PRINTER.json(
            "/printer/objects/query?print_stats&display_status&virtual_sdcard&heater_bed&extruder&extruder1&extruder2&extruder3&toolhead&webhooks")})

    def get_api_snapshot(self):
        """Only the cameras that Moonraker lists: no open proxy."""
        cams = ((PRINTER.json("/server/webcams/list") or {}).get("result") or {}).get("webcams") or []
        cams = [c for c in cams if c.get("service") != "iframe" and c.get("snapshot_url")]
        which_one = self.ask.get("cam", "0")
        cam = cams[int(which_one)] if which_one.isascii() and which_one.isdigit() and int(which_one) < len(cams) else None
        if not cam:
            return self.out("no camera", 404, "text/plain")
        urls = [cam["snapshot_url"]]
        if "action=stream" in str(cam.get("stream_url")):       # a wrong snapshot URL: mjpg-streamer's own
            urls.append(cam["stream_url"].replace("action=stream", "action=snapshot"))
        there = urllib.parse.urlsplit(PRINTER.moonraker()).hostname or "127.0.0.1"
        for url in urls:
            parts = urllib.parse.urlsplit(urllib.parse.urljoin("http://%s/" % there, url))
            if parts.scheme != "http" or not parts.hostname:
                continue
            host = there if parts.hostname in ("127.0.0.1", "localhost") else resolve(parts.hostname)
            try:
                with urllib.request.urlopen(parts._replace(netloc="%s:%d" % (host, parts.port or 80)).geturl(), timeout=5) as r:
                    kind, data = r.headers.get_content_type(), r.read(3 * 1024 * 1024)
                if kind.startswith("image/") and data:
                    return self.out(data, kind=kind)
            except (OSError, ValueError):
                pass
        self.out("camera", 502, "text/plain")

    def get_api_history(self):
        try:
            self.out(PRINTER.get("/server/history/list?limit=30&order=desc"))
        except OSError:
            raise Refuse(502, "printer not reachable")

    @staticmethod
    def in_history(name):
        jobs = ((PRINTER.json("/server/history/list?limit=30&order=desc") or {}).get("result") or {}).get("jobs") or []
        return any(j.get("filename") == name for j in jobs)

    def send(self, path, refused):
        try:
            PRINTER.get(path, "POST", 30)
            return True
        except OSError:
            raise Refuse(502, refused)
        finally:
            log("%s by %s (%s)" % (path, self.user.name if self.user else "LAN", self.ip))

    def post_api_act(self):
        what = self.form.get("action")
        if what not in ("pause", "resume", "cancel"):
            raise Refuse(400, "unknown action")
        self.send("/printer/print/" + what, "printer refused the action")
        self.out({"ok": what})

    def post_api_reprint(self):
        name = self.form.get("filename", "")
        if not name or ".." in name or name.startswith("/"):
            raise Refuse(400, "invalid file")
        stats = PRINTER.json("/printer/objects/query?print_stats=state")
        if stats is None:
            raise Refuse(502, "printer not reachable")
        if stats["result"]["status"].get("print_stats", {}).get("state") not in ("standby", "complete", "cancelled", "error"):
            raise Refuse(409, "printer is busy")
        if not self.in_history(name):
            raise Refuse(403, "file not in history")
        self.send("/printer/print/start?filename=" + urllib.parse.quote(name), "printer refused the print (file missing?)")
        self.out({"ok": "print started"})

    def get_api_thumb(self):
        """The thumbnail of the print now, for everybody; of a file of the history, for the operators."""
        if "current" in self.ask:
            now = PRINTER.json("/printer/objects/query?print_stats=filename") or {}
            name = now.get("result", {}).get("status", {}).get("print_stats", {}).get("filename") or ""
        else:
            name = self.ask.get("file", "")
            name = name if self.can_act() and self.in_history(name) else ""
        meta = (PRINTER.json("/server/files/metadata?filename=" + urllib.parse.quote(name)) or {}) if name and ".." not in name else {}
        thumbs = [t for t in meta.get("result", {}).get("thumbnails") or [] if t.get("relative_path") and (t.get("width") or 0) <= 400]
        if not thumbs:
            return self.out("none", 404, "text/plain")
        path = os.path.join(os.path.dirname(name), max(thumbs, key=lambda t: t.get("width") or 0)["relative_path"])
        try:
            self.out(PRINTER.get("/server/files/gcodes/" + urllib.parse.quote(path)), kind="image/jpeg" if path.endswith((".jpg", ".jpeg")) else "image/png")
        except urllib.error.URLError:
            self.out("none", 404, "text/plain")


SLOW = threading.Lock()


class Server(ThreadingHTTPServer):
    daemon_threads, allow_reuse_address, request_queue_size = True, True, 32

    def handle_error(self, request, client_address):
        pass


def down():
    load_quiet()
    VPN.ask_route("off")
    VPN.down()


def load_quiet():
    for line in lines("config"):
        key, _, value = line.partition("=")
        if key in CFG and key not in ("port", "enabled"):
            CFG[key] = value


def remove_page():
    load_quiet()
    ip = PRINTER.ip()
    if ip:
        from happyscreen import ask
        try:
            print(ask(ip, API_PORT, "cmd/oc-happyscreen", b'{"remove": "oc-wireguard"}').get("stdout", "").strip())
        except (OSError, ValueError):
            pass                # no page there, or the printer is off


def main():
    global SCREEN
    os.makedirs(DATA, mode=0o700, exist_ok=True)
    os.chmod(DATA, 0o700)
    load()
    if not CFG["sbc_host"] and lan_ip():
        CFG["sbc_host"] = lan_ip()
        save_config()
        log("SBC IP %s, saved" % CFG["sbc_host"])
    PRINTER.ip()
    from screen import Screen
    SCREEN = Screen(sys.modules["__main__"], os.path.join(DATA, "screen.json"))
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *a: STOP.set())
    log("v%s starting, %d users, VPN %s" % (VERSION, len(USERS), "on" if CFG["enabled"] else "off"))
    with LOCK:
        try:
            VPN.apply()
        except Failed:
            pass                # the page shows it
        VPN.look()
    SCREEN.start()
    server = Server(("0.0.0.0", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    log("web page on port %d" % PORT)
    while not STOP.wait(15):
        with LOCK:
            try:
                VPN.look()
                VPN.watch()
            except Failed:
                pass
            except Exception as e:
                log("%s: %s" % (type(e).__name__, e))
    server.shutdown()
    log("stopped")              # the interface stays: a restart of the service must not cut off who is connected


SCREEN = None
if __name__ == "__main__":
    if sys.argv[1:2] == ["--sudoers"] and len(sys.argv) == 3:
        print(sudoers(sys.argv[2]), end="")
    elif sys.argv[1:] == ["--down"]:
        down()
    elif sys.argv[1:] == ["--remove-page"]:
        remove_page()
    elif sys.argv[1:]:
        raise SystemExit(__doc__)
    else:
        main()
