import argparse, collections, ipaddress, json, statistics, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE = Path.home() / "tlsguard"; CFG = BASE / "config"; OUT = BASE / "results"
IFACE, PORT = "ens33", 8765
HELPER, TTL, MAX_BLOCKS, BLOCK_SECS = "/usr/local/bin/tlsguard-block", "10m", 5, 600
LAB_IPS = {"192.168.10.20"}
SCRIPT_UAS = ("powershell", "curl", "wget", "python", "bitsadmin", "certutil", "mshta", "rundll32", "regsvr32")
BAD_TLDS = (".click", ".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz", ".monster", ".quest", ".sbs")
LABEL = {"NORMAL": "NORMAL", "WATCH": "WATCH - unusual, not enough evidence",
         "SUSPICIOUS": "SUSPICIOUS - malware-like behaviour"}
S = {"auto_block": True, "zeek": "starting", "blocks": {}, "info": {}, "groups": {}}
lock = threading.Lock()
browser_ja4 = {}
flows = collections.deque(maxlen=40)

def read_set(name):
    try:
        return {l.strip().lower() for l in (CFG / name).read_text().splitlines()
                if l.strip() and not l.startswith("#")}
    except OSError:
        return set()

def log_event(msg):
    line = time.strftime("%F %T ") + msg
    print(line, flush=True)
    with (OUT / "engine_events.log").open("a") as f:
        f.write(line + "\n")

def events_tail():
    try:
        return (OUT / "engine_events.log").read_text().splitlines()[-12:]
    except OSError:
        return []

def clean(v):
    return "" if v in ("-", "(empty)", None) else v

def sni_allowed(sni):
    return bool(sni) and any(sni == d or sni.endswith("." + d) for d in read_set("allowlist_sni.txt"))

def bad_tld(host):
    return bool(host) and any(host.endswith(t) for t in BAD_TLDS)

def learn(ja4, sni):
    if ja4 and sni:
        browser_ja4.setdefault(ja4, set()).add(sni)

def is_browser_like(ja4):
    return len(browser_ja4.get(ja4, ())) >= 5

class Tail:
    def __init__(self, path):
        self.path, self.pos, self.fields = path, 0, []
    def rows(self):
        out = []
        try:
            with open(self.path, encoding="utf-8", errors="replace") as f:
                f.seek(self.pos)
                while True:
                    line = f.readline()
                    if not line or not line.endswith("\n"):
                        break
                    self.pos = f.tell()
                    line = line.rstrip("\n")
                    if line.startswith("#fields\t"):
                        self.fields = line.split("\t")[1:]
                    elif line and not line.startswith("#") and self.fields:
                        v = line.split("\t")
                        if len(v) == len(self.fields):
                            out.append(dict(zip(self.fields, v)))
        except OSError:
            pass
        return out

def evaluate(g):
    rows = list(g)
    snis = {x["sni"] for x in rows if x["sni"]}
    if any(sni_allowed(s) for s in snis):
        return 0, ["allow-listed site"], {}
    score, why, st = 0, [], {}
    ts = [x["ts"] for x in rows]
    if len(ts) >= 6:
        iv = [b - a for a, b in zip(ts, ts[1:])][-11:]
        m = statistics.mean(iv)
        if m > 0:
            cv = statistics.pstdev(iv) / m
            st = {"mean": round(m, 2), "cv": round(cv, 3)}
            if 2 <= m <= 900 and cv <= 0.15:
                score += 3; why.append("regular timing (CV %.3f)" % cv)
    if len([t for t in ts if ts[-1] - t <= 120]) >= 8:
        score += 2; why.append("8+ handshakes in 2 min to one server")
    if not snis:
        score += 1; why.append("no SNI (direct to IP)")
    if any(bad_tld(s) for s in snis):
        score += 2; why.append("high-risk TLD")
    uas = {x.get("ua", "").lower() for x in rows if x.get("ua")}
    if any(any(tool in u for tool in SCRIPT_UAS) for u in uas):
        score += 4; why.append("script/PowerShell user-agent")
    j4 = {x["ja4"] for x in rows if x["ja4"]}
    if j4 and not any(is_browser_like(j) for j in j4):
        score += 1; why.append("fingerprint never seen from a browser")
    wl = read_set("fingerprint_watchlist.txt")
    if wl & ({j.lower() for j in j4} | {x["ja3"].lower() for x in rows if x["ja3"]}):
        score += 3; why.append("fingerprint on watchlist")
    return score, why, st

def verdict(score):
    return "SUSPICIOUS" if score >= 4 else "WATCH" if score >= 2 else "NORMAL"

def handle(r, proto="TLS", offline=False):
    try:
        ip, port, ts = r["id.resp_h"], r["id.resp_p"], float(r["ts"])
        a = ipaddress.ip_address(ip)
    except (KeyError, ValueError):
        return
    if proto == "HTTP":
        sni = clean(r.get("host")).lower()
        ja4, ja3, tls_ver, ja4s = "", "", "HTTP", ""
        ua = clean(r.get("user_agent"))
    else:
        sni = clean(r.get("server_name")).lower()
        ja4, ja3 = clean(r.get("ja4")), clean(r.get("ja3"))
        tls_ver, ja4s = clean(r.get("version")), clean(r.get("ja4s"))
        ua = ""
        learn(ja4, sni)
    with lock:
        flows.append({"time": time.strftime("%H:%M:%S", time.localtime(ts)), "dst": ip + ":" + port, "sni": sni,
                      "tls": tls_ver, "ja3": ja3, "ja4": ja4, "ja4s": ja4s})
        S["seen"] = S.get("seen", 0) + 1
    if a.version != 4 or not (a.is_global or ip in LAB_IPS):
        return
    key, do_block = ip + ":" + port, False
    with lock:
        g = S["groups"].setdefault(key, collections.deque(maxlen=30))
        g.append({"ts": ts, "ja4": ja4, "ja3": ja3, "sni": sni, "ua": ua})
        while g and ts - g[0]["ts"] > 900:
            g.popleft()
        score, why, st = evaluate(g)
        v = verdict(score)
        blocked = time.time() - S["blocks"].get(ip, 0) < BLOCK_SECS
        prev = S["info"].get(key, {}).get("verdict")
        if v == "SUSPICIOUS" and not blocked and S["auto_block"] and not offline:
            do_block = sum(1 for t in S["blocks"].values() if time.time() - t < BLOCK_SECS) < MAX_BLOCKS
        action = "BLOCKED" if blocked else ("OFFLINE-ALERT" if offline and v != "NORMAL" else ("DETECTED (auto-block off)" if v == "SUSPICIOUS" and not S["auto_block"] else "-"))
        S["info"][key] = {"verdict": v, "action": action, "server": key,
                          "sni": ",".join(sorted({x["sni"] for x in g if x["sni"]})),
                          "flows": len(g), "mean": st.get("mean"), "cv": st.get("cv"),
                          "ja4": next((x["ja4"] for x in reversed(g) if x["ja4"]), ""),
                          "score": score, "why": "; ".join(why)}
    if do_block:
        res = subprocess.run(["sudo", "-n", HELPER, "add", ip, TTL], capture_output=True, text=True)
        with lock:
            if res.returncode == 0:
                S["blocks"][ip] = time.time()
                S["info"][key]["action"] = "BLOCKED"
                S["groups"][key].clear()
            else:
                S["info"][key]["action"] = "BLOCK FAILED"
        log_event("%s %s score=%d %s" % ("BLOCKED" if res.returncode == 0 else "BLOCK FAILED", key, score, "; ".join(why)))
    elif v != "NORMAL" and v != prev:
        log_event("%s %s (%s) score=%d %s" % (v, key, sni or "-", score, "; ".join(why)))

def seed():
    for p in list(OUT.glob("live/*/ssl.log")) + list(OUT.glob("engine/*/ssl.log")):
        for r in Tail(p).rows():
            learn(clean(r.get("ja4")), clean(r.get("server_name")).lower())
    log_event("engine started; browser-like JA4s learned from old logs: %d" % sum(1 for s in browser_ja4.values() if len(s) >= 5))

def run_zeek():
    while True:
        d = OUT / "engine" / time.strftime("%Y%m%dT%H%M%S")
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "zeek-console.log", "w") as con:
            p = subprocess.Popen(["/opt/zeek/bin/zeek", "-C", "-i", IFACE, "local"], cwd=d,
                                 stdout=con, stderr=subprocess.STDOUT)
            tail_ssl = Tail(d / "ssl.log")
            tail_http = Tail(d / "http.log")
            S["zeek"] = "running on " + IFACE
            while p.poll() is None:
                for r in tail_ssl.rows():
                    handle(r, "TLS")
                for r in tail_http.rows():
                    handle(r, "HTTP")
                time.sleep(1)
        S["zeek"] = "stopped (exit %s), restarting" % p.returncode
        time.sleep(5)

def run_offline_pcap(pcap_path):
    d = OUT / "offline_test"
    d.mkdir(parents=True, exist_ok=True)
    for f in d.glob("*.log"):
        f.unlink()
    subprocess.run(["/opt/zeek/bin/zeek", "-C", "-r", str(pcap_path), "local"], cwd=d)
    events = []
    for fpath, proto in [(d / "ssl.log", "TLS"), (d / "http.log", "HTTP")]:
        for r in Tail(fpath).rows():
            try:
                events.append((float(r["ts"]), proto, r))
            except (KeyError, ValueError):
                pass
    events.sort(key=lambda x: x[0])
    for _, proto, r in events:
        handle(r, proto, offline=True)
    print("\n=== TLS-GUARD Engine Offline PCAP Verification ===")
    for row in sorted(S["info"].values(), key=lambda x: -x["score"]):
        if row["verdict"] != "NORMAL":
            print("[%s] %s (%s) | Flows: %s | Score: %s | Why: %s" % (
                row["verdict"], row["server"], row["sni"] or "-", row["flows"], row["score"], row["why"]))

PAGE = """<!doctype html><meta charset=utf-8><title>TLS-GUARD Engine</title>
<style>body{font:14px system-ui;background:#0a1020;color:#eef;margin:20px}table{border-collapse:collapse;width:100%}
th,td{padding:6px 8px;border-bottom:1px solid #263650;text-align:left;vertical-align:top}
.SUSPICIOUS{color:#ff6b7d;font-weight:700}.WATCH{color:#ffd166}.NORMAL{color:#6be3ad}button{padding:8px 12px;margin-right:8px}</style>
<h2>TLS-GUARD Dashboard - automatic detection and blocking (this VM, ens33)</h2><div id=top></div><div id=cnt></div>
<p><button onclick="post('/toggle')">Toggle auto-block</button><button onclick="post('/unblock')">Unblock all</button></p><h3>Servers and verdicts</h3><table id=t></table><h3>Blocked now</h3><div id=b></div><h3>Live TLS flows with fingerprints</h3><table id=f></table><h3>Recent decisions</h3><pre id=e></pre>
<script>
async function post(p){await fetch(p,{method:'POST'});load()}
async function load(){const d=await (await fetch('/api')).json();
document.getElementById('top').textContent='Auto-block: '+(d.auto_block?'ON':'OFF')+' | Zeek: '+d.zeek+' | servers tracked: '+d.rows.length;
const t=document.getElementById('t');t.textContent='';const h=t.insertRow();
['Verdict','Action','Server','SNI','Flows','Mean s','CV','JA4','Score','Why'].forEach(x=>{const c=document.createElement('th');c.textContent=x;h.appendChild(c)});
d.rows.forEach(r=>{const row=t.insertRow();[r.label,r.action,r.server,r.sni,r.flows,r.mean,r.cv,r.ja4,r.score,r.why].forEach((x,i)=>{const c=row.insertCell();c.textContent=x??'';if(i==0)c.className=r.verdict})})}
async function load2(){const d=await (await fetch('/api')).json();
document.getElementById('cnt').textContent='TLS handshakes seen: '+d.seen;
const b=document.getElementById('b');b.textContent=d.blocked.length?'':'Nothing blocked right now.';
d.blocked.forEach(ip=>{const x=document.createElement('button');x.textContent='Unblock '+ip;x.onclick=()=>post('/unblock?ip='+ip);b.appendChild(x)});
const f=document.getElementById('f');f.textContent='';const h=f.insertRow();
['Time','Destination','SNI','TLS','JA3','JA4','JA4S'].forEach(x=>{const c=document.createElement('th');c.textContent=x;h.appendChild(c)});
d.flows.slice().reverse().forEach(r=>{const row=f.insertRow();[r.time,r.dst,r.sni,r.tls,r.ja3,r.ja4,r.ja4s].forEach(x=>{row.insertCell().textContent=x||''})});
document.getElementById('e').textContent=d.events.join(String.fromCharCode(10))}
load();load2();setInterval(()=>{load();load2()},2000)
</script>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def _send(self, code, body, ctype):
        b = body.encode()
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/api":
            with lock:
                rows = sorted(S["info"].values(), key=lambda x: -x["score"])
                d = {"auto_block": S["auto_block"], "zeek": S["zeek"],
                     "rows": [dict(x, label=LABEL[x["verdict"]]) for x in rows],
                     "flows": list(flows)[-25:], "seen": S.get("seen", 0),
                     "blocked": sorted(i for i, t in S["blocks"].items() if time.time() - t < BLOCK_SECS),
                     "events": events_tail()}
            self._send(200, json.dumps(d), "application/json")
        else:
            self._send(200, PAGE, "text/html; charset=utf-8")
    def do_POST(self):
        o = self.headers.get("Origin")
        if o and o not in ("http://127.0.0.1:%d" % PORT, "http://localhost:%d" % PORT):
            return self._send(403, "{}", "application/json")
        if self.path == "/toggle":
            with lock:
                S["auto_block"] = not S["auto_block"]
        elif self.path.startswith("/unblock"):
            ip = self.path.partition("?ip=")[2]
            try:
                ip = str(ipaddress.ip_address(ip)) if ip else ""
            except ValueError:
                ip = ""
            subprocess.run(["sudo", "-n", HELPER, "del", ip] if ip else ["sudo", "-n", HELPER, "flush"], capture_output=True)
            with lock:
                if ip:
                    S["blocks"].pop(ip, None)
                else:
                    S["blocks"].clear()
        self._send(200, "{}", "application/json")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", help="Test engine detection logic against an offline PCAP file")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    seed()
    if args.pcap:
        run_offline_pcap(Path(args.pcap).expanduser())
    else:
        threading.Thread(target=run_zeek, daemon=True).start()
        ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
