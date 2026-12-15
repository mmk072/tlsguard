#!/usr/bin/env python3
"""TLS-GUARD blocker: acts on FRESH dashboard cues, strict policy, blocks via root helper (nftables, 10 min TTL)."""
import ipaddress, json, subprocess, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path
API = "http://127.0.0.1:8765/api/state"
HELPER = "/usr/local/bin/tlsguard-block"
CFG = Path.home() / "tlsguard" / "config"
LOG = Path.home() / "tlsguard" / "results" / "block_decisions.log"
LAB_IPS = {"192.168.10.20"}
TTL, MAX_ACTIVE, MAX_CV, FRESH = "10m", 5, 0.15, 150
done, skipped, active = set(), set(), {}

def say(msg):
    line = time.strftime("%F %T ") + msg
    print(line, flush=True)
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a") as f:
        f.write(line + "\n")

def allowlist():
    try:
        return {l.strip().lower() for l in (CFG / "allowlist_sni.txt").read_text().splitlines()
                if l.strip() and not l.startswith("#")}
    except OSError:
        return set()

def sni_for(state, ip):
    for f in reversed(state.get("live_flows", [])):
        if f.get("destination", "").rsplit(":", 1)[0] == ip and f.get("server_name") not in (None, "", "not logged", "-"):
            return f["server_name"].lower()
    return ""

def decide(state, ip):
    if ip in LAB_IPS:
        return True, "lab host"
    if not ipaddress.ip_address(ip).is_global:
        return False, "non-public"
    sni = sni_for(state, ip)
    if not sni:
        return False, "no SNI seen (fail-safe)"
    if any(sni == d or sni.endswith("." + d) for d in allowlist()):
        return False, "allow-listed SNI " + sni
    return True, "public, SNI " + sni

def age(ts):
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(ts)).total_seconds()
    except Exception:
        return 1e9

say("blocker started (acts only on cues newer than %ss)" % FRESH)
while True:
    try:
        state = json.load(urllib.request.urlopen(API, timeout=5))
        now = time.time()
        for ip in [i for i, t in active.items() if now - t > 600]:
            del active[ip]
        for e in state.get("events", []):
            if e.get("decision") != "REVIEW_PERIODIC_PATTERN":
                continue
            key = (e.get("updated"), e.get("destination"))
            if key in done:
                continue
            if age(e.get("updated", "")) > FRESH:
                done.add(key); continue
            ip = str(e.get("destination", "")).rsplit(":", 1)[0]
            try:
                cv = float(e.get("cv"))
                ipaddress.ip_address(ip)
            except Exception:
                done.add(key); continue
            if not state.get("auto_block"):
                if key not in skipped:
                    skipped.add(key); say("SKIP %s: dashboard auto-block is OFF (tick it within %ss)" % (ip, FRESH))
                continue
            done.add(key)
            if cv > MAX_CV or ip in active:
                continue
            ok, why = decide(state, ip)
            if not ok:
                say("REFUSED %s: %s" % (ip, why)); continue
            if len(active) >= MAX_ACTIVE:
                say("REFUSED %s: max active blocks reached" % ip); continue
            r = subprocess.run(["sudo", "-n", HELPER, "add", ip, TTL], capture_output=True, text=True)
            if r.returncode == 0:
                active[ip] = now
                say("BLOCKED %s ttl=%s (%s, CV=%s)" % (ip, TTL, why, cv))
            else:
                say("BLOCK FAILED %s: %s" % (ip, (r.stderr or r.stdout).strip()[:100]))
    except Exception as ex:
        say("watcher error: " + str(ex)[:100])
    time.sleep(2)
