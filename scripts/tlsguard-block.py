#!/usr/bin/env python3
import ipaddress, re, subprocess, sys
NEVER = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "192.168.42.1"}
def nft(*a):
    return subprocess.run(["nft", *a], capture_output=True, text=True)
def ensure():
    nft("add", "table", "inet", "tlsguard")
    nft("add", "set", "inet", "tlsguard", "blocked", "{ type ipv4_addr; flags timeout; }")
    nft("add", "chain", "inet", "tlsguard", "out", "{ type filter hook output priority 0; policy accept; }")
    if "@blocked" not in nft("list", "chain", "inet", "tlsguard", "out").stdout:
        nft("add", "rule", "inet", "tlsguard", "out", "ip", "daddr", "@blocked", "drop")

a = sys.argv[1:]
if not a:
    sys.exit("usage: add IP [TTL] | del IP | list | flush | remove-all")
cmd = a[0]
if cmd in ("add", "del"):
    ip = ipaddress.ip_address(a[1])
    if ip.version != 4 or not (ip.is_global or str(ip) == "192.168.10.20") or str(ip) in NEVER:
        sys.exit("refused: " + str(ip))
ensure()
if cmd == "add":
    ttl = a[2] if len(a) > 2 else "10m"
    if not re.fullmatch(r"\d{1,3}[smh]", ttl):
        sys.exit("bad ttl")
    r = nft("add", "element", "inet", "tlsguard", "blocked", "{ %s timeout %s }" % (ip, ttl))
elif cmd == "del":
    r = nft("delete", "element", "inet", "tlsguard", "blocked", "{ %s }" % ip)
elif cmd == "list":
    r = nft("list", "set", "inet", "tlsguard", "blocked")
elif cmd == "flush":
    r = nft("flush", "set", "inet", "tlsguard", "blocked")
elif cmd == "remove-all":
    r = nft("delete", "table", "inet", "tlsguard")
else:
    sys.exit("unknown command")
sys.stdout.write(r.stdout); sys.stderr.write(r.stderr); sys.exit(r.returncode)
