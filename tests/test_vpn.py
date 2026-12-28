"""A true WireGuard between network namespaces: SBC (here), a phone outside, the Creator on the LAN without a route back.
As root, on a machine for tests only (it writes a sudo rule and firewall chains, and takes them away):

    python3 -I tests/test_vpn.py [USER]        needs wireguard-tools, wireguard-go or the kernel module, iptables, sudo"""
import http.server, json, os, pwd, shutil, signal, subprocess, sys, tempfile, threading, time, urllib.error, urllib.parse, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
USER, PORT, RULE = (sys.argv[1:] or ["nobody"])[0], 8792, "/etc/sudoers.d/ocwg-test"
bad = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "   %s" % (detail,)), flush=True)
    if not ok: bad.append(name)


def sh(command, ok=True, **k):
    r = subprocess.run(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **k)
    if ok and r.returncode: raise SystemExit("%s\n%s" % (command, r.stdout))
    return r.stdout


def wait(test, seconds=15):
    end = time.time() + seconds
    while time.time() < end and not test(): time.sleep(0.2)
    return test()


def clean():
    for ns in ("phone", "creator"): sh("ip netns pids %s | xargs -r kill -9; ip netns del %s" % (ns, ns), ok=False)
    for link in ("wan0", "lan0", "ocwg0"): sh("ip link del " + link, ok=False)
    if os.path.exists(RULE): os.unlink(RULE)


SERVER = """
import http.server,sys,threading,time,json
class H(http.server.BaseHTTPRequestHandler):
    def log_message(s,*a): pass
    def do_GET(s):
        b=json.dumps({"from":s.client_address[0],"result":{}}).encode(); s.send_response(200); s.send_header("Content-Length",str(len(b))); s.end_headers(); s.wfile.write(b)
for p in sys.argv[1:]: threading.Thread(target=http.server.ThreadingHTTPServer(("0.0.0.0",int(p)),H).serve_forever,daemon=True).start()
time.sleep(9999)"""
BRIDGE = """
import http.server,sys,os,json,subprocess
class H(http.server.BaseHTTPRequestHandler):
    def log_message(s,*a): pass
    def do_POST(s):
        d=s.rfile.read(int(s.headers["Content-Length"])); r=subprocess.run(["sh",sys.argv[1]],input=d,stdout=-1,stderr=-1,env=dict(os.environ,OC_BRIDGE_PEER=s.client_address[0]))
        b=json.dumps({"success":r.returncode==0 and s.path=="/api/cmd/oc-wg-route","stdout":r.stdout.decode()}).encode(); s.send_response(200); s.send_header("Content-Length",str(len(b))); s.end_headers(); s.wfile.write(b)
http.server.ThreadingHTTPServer(("0.0.0.0",8765),H).serve_forever()"""
clean()
home = tempfile.mkdtemp(); os.chmod(home, 0o755); data = home + "/data"; os.mkdir(data); shutil.chown(data, USER)
shutil.copytree(ROOT, home + "/plugin", ignore=shutil.ignore_patterns(".git", "__pycache__")); APP = home + "/plugin/app/oc_wireguard.py"
open(home + "/mode", "w").write("on")
sh("""ip netns add phone; ip netns add creator
ip link add wan0 type veth peer name eth0 netns phone; ip addr add 10.99.0.1/24 dev wan0; ip link set wan0 up
ip link add lan0 type veth peer name eth0 netns creator; ip addr add 192.168.77.1/24 dev lan0; ip link set lan0 up
ip -n phone addr add 10.99.0.2/24 dev eth0; ip -n phone link set eth0 up; ip -n phone link set lo up
ip -n creator addr add 192.168.77.2/24 dev eth0; ip -n creator link set eth0 up; ip -n creator link set lo up""")
servers = [subprocess.Popen(["ip", "netns", "exec", "creator", sys.executable, "-c", SERVER, "80", "7125", "8085", "22"]),
           subprocess.Popen([sys.executable, "-c", SERVER, "80", "7125", "2222"])]
with open(RULE, "w") as f: f.write(sh("%s %s --sudoers %s" % (sys.executable, APP, USER)))
os.chmod(RULE, 0o440); sh("visudo -cf " + RULE)
env = dict(os.environ, HOME=home, OC_WG_DATA=data, OC_MODE_MONITOR="file://" + home + "/mode?", OC_MODE_CONFIG=home + "/none", PYTHONDONTWRITEBYTECODE="1")


def start():
    p = subprocess.Popen([sys.executable, APP], env=env, user=USER, group=pwd.getpwnam(USER).pw_gid, extra_groups=[], stdout=open(home + "/log", "a"), stderr=subprocess.STDOUT)
    wait(lambda: call("/api/whoami")[0] == 200); return p


cookie = ""
def call(path, form=None, body=None, raw=False):
    global cookie
    sent = json.dumps(body).encode() if body is not None else None if form is None else urllib.parse.urlencode(form).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), sent, {"Cookie": cookie}), timeout=30) as x:
            cookie = (x.headers.get("Set-Cookie") or cookie).split(";")[0]; d = x.read(); return x.status, d.decode() if raw else json.loads(d)
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
    except OSError as e: return 0, str(e)


def phone(command, ok=False): return sh("ip netns exec phone " + command, ok=ok)
def get(url): return phone("curl -s -m 4 -o /dev/null -w '%%{http_code}' %s" % url).strip()[-3:]
def users(): return {u["name"]: u for u in call("/api/status")[1]["peers"]}


tel = []
def join(name):
    """The phone scans the QR of this user"""
    ident = users()[name]["id"]; conf = call("/api/peer/conf?id=%d" % ident, raw=True)[1]
    for old in tel: old.kill(); old.wait()
    tel.clear(); phone("ip link del tel0"); sh("rm -f /var/run/wireguard/tel0.sock")
    if phone("ip link add tel0 type wireguard").strip(): tel.append(subprocess.Popen(["ip", "netns", "exec", "phone", "wireguard-go", "-f", "tel0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    wait(lambda: "tel0" in phone("ip link show tel0") and "does not" not in phone("ip link show tel0")); time.sleep(.5)
    with open(home + "/tel.conf", "w") as f: f.write("\n".join(l for l in conf.splitlines() if not l.startswith(("Address", "DNS"))) + "\n")
    phone("wg setconf tel0 %s/tel.conf" % home, True)
    phone("ip addr add %s dev tel0" % [l for l in conf.splitlines() if l.startswith("Address")][0].split(" = ")[1], True); phone("ip link set tel0 up", True)
    for net in [l for l in conf.splitlines() if l.startswith("AllowedIPs")][0].split(" = ")[1].split(", "): phone("ip route replace %s dev tel0" % net, True)
    return conf


service = start()
try:
    check("runs as the normal user", int(sh("stat -c %%u /proc/%d" % service.pid)) == pwd.getpwnam(USER).pw_uid)
    call("/api/setup", {"user": "me", "pass": "secret1"})
    s = call("/api/settings", {"port": 51999, "endpoint": "10.99.0.1", "dns": "", "soc_ip": "192.168.77.2", "sbc_host": "192.168.77.1", "enabled": 1})
    s = call("/api/status")[1]
    check("the VPN is up, with firewall and NAT", s["up"] and s["firewall"] and s["nat"] and not s["error"], (s, open(home + "/log").read()))
    for role in ("admin", "full", "operator", "viewer"): call("/api/peer/add", {"name": role, "role": role})
    HERE, THERE, VPN = "http://192.168.77.1", "http://192.168.77.2", "http://10.87.92.1"
    places = [VPN + ":8792/", HERE + ":8792/", HERE + ":80/", HERE + ":7125/", HERE + ":2222/", THERE + ":80/", THERE + ":7125/", THERE + ":8085/", THERE + ":22/"]
    want = {"admin": "111111111", "full": "111101110", "operator": "110000000", "viewer": "110000000"}
    for role, yes in want.items():
        conf = join(role); got = "".join("1" if get(p) == "200" else "0" for p in places)
        check("%s gets where he may, and only there" % role, got == yes, (got, yes))
        if role == "admin":
            check("the Creator sees the SBC: no route needed there", json.loads(phone("curl -s -m 4 %s:80/" % THERE))["from"] == "192.168.77.1")
            check("connected", users()["admin"]["connected"] and not users()["viewer"]["connected"], users())
            check("the management page over the VPN", "/api/peer/add" in phone("curl -s -m 4 %s:8792/" % VPN))
        else: check("%s: no management page" % role, "/api/peer/add" not in phone("curl -s -m 4 %s:8792/" % VPN) and "forbidden" in phone("curl -s -m 4 %s:8792/api/whoami" % VPN))
    join("full"); check("full is in", get(THERE + ":80/") == "200"); ident = users()["full"]["id"]
    call("/api/peer/enable", {"id": ident, "on": 0}); check("disabled: cut off at once", get(THERE + ":80/") == "000" and get(VPN + ":8792/") == "000")
    call("/api/peer/enable", {"id": ident, "on": 1}); check("enabled again: back by itself", wait(lambda: get(THERE + ":80/") == "200", 40))
    hs = sh("wg show ocwg0 latest-handshakes"); call("/api/peer/enable", {"id": users()["viewer"]["id"], "on": 0}); call("/api/peer/add", {"name": "new", "role": "viewer"})
    check("changes to the others do not touch his connection", all(l in sh("wg show ocwg0 latest-handshakes") for l in hs.splitlines() if not l.endswith("\t0") and users()["full"]) or get(THERE + ":80/") == "200")
    call("/api/peer/role", {"id": ident, "role": "viewer"}); check("another role: at once", get(THERE + ":80/") != "200" and get(VPN + ":8792/") == "200")
    call("/api/peer/role", {"id": ident, "role": "full"})
    service.send_signal(signal.SIGTERM); check("stops at once", service.wait(5) == 0); check("the VPN goes on without the service", get(THERE + ":80/") == "200")
    n = sh("iptables -S"); service = start(); call("/api/login", {"user": "me", "pass": "secret1"})
    check("started again: still in, same rules, once each", get(THERE + ":80/") == "200" and sh("iptables -S") == n and n.count("-j OCWG_IN") == 1, sh("iptables -S"))
    sh("iptables -F INPUT; iptables -F FORWARD; iptables -P FORWARD DROP")
    check("rules flushed by others: back in a minute", wait(lambda: get(THERE + ":80/") == "200", 80), sh("iptables -S")); sh("iptables -P FORWARD ACCEPT")
    sh("ip link del ocwg0"); check("interface deleted by others: back in a minute", wait(lambda: get(VPN + ":8792/") == "200", 100), open(home + "/log").read()[-600:])
    call("/api/settings", {"port": 51999, "endpoint": "10.99.0.1", "soc_ip": "192.168.77.2", "sbc_host": "192.168.77.1", "enabled": 0})
    check("VPN off", not os.path.exists("/sys/class/net/ocwg0") and not call("/api/status")[1]["up"])
    call("/api/settings", {"port": 51999, "endpoint": "10.99.0.1", "soc_ip": "192.168.77.2", "sbc_host": "192.168.77.1", "enabled": 1})
    check("VPN on again", wait(lambda: get(THERE + ":80/") == "200", 40))
    check("files only for him", all(os.stat(data + "/" + f).st_mode & 0o77 == 0 for f in ("peers", "config")) and os.stat(data).st_mode & 0o77 == 0)
    # a kernel without NAT: the Creator gets the route from its API Server
    service.terminate(); service.wait(5); sh("iptables -t nat -F")
    env.update(OC_WG_NO_NAT="1"); service = start(); call("/api/login", {"user": "me", "pass": "secret1"})
    check("no NAT, no answer from the Creator: only the SBC, and the page says it", get(HERE + ":80/") == "200" and get(THERE + ":80/") != "200" and not call("/api/status")[1]["nat"])
    servers.append(subprocess.Popen(["ip", "netns", "exec", "creator", sys.executable, "-c", BRIDGE, os.path.join(os.path.dirname(ROOT), "api-server", "bridge", "oc-wg-route")]))
    check("no NAT: the Creator puts the route by itself", wait(lambda: get(THERE + ":80/") == "200", 90), sh("ip -n creator route"))
    check("it sees the phone itself now", json.loads(phone("curl -s -m 4 %s:80/" % THERE))["from"].startswith("10.87.92.") and call("/api/status")[1]["nat"])
    sh("ip -n creator route del 10.87.92.0/24"); check("the printer has restarted: the route is back", wait(lambda: get(THERE + ":80/") == "200", 90))
    service.terminate(); service.wait(5)
    sh("%s %s --down" % (sys.executable, APP), env=env, user=USER, group=pwd.getpwnam(USER).pw_gid, extra_groups=[])
    check("--down leaves nothing", "OCWG" not in sh("iptables-save") and not os.path.exists("/sys/class/net/ocwg0"), sh("iptables-save"))
    check("and no route on the Creator", "10.87.92" not in sh("ip -n creator route"))
finally:
    service.kill(); [s.kill() for s in servers + tel]
    if bad: print(open(home + "/log").read()[-3000:])
    clean(); shutil.rmtree(home)
print("ALL OK" if not bad else "%d FAILURES" % len(bad)); sys.exit(bool(bad))
