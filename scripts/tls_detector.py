import argparse, csv, datetime, json, statistics
from collections import defaultdict
from pathlib import Path

BASE = Path.home() / "tlsguard"
BAD_UAS = ("powershell", "curl", "wget", "python", "bitsadmin", "certutil", "mshta")
BAD_TLDS = (".click", ".top", ".xyz", ".tk", ".icu", ".buzz")

def read_zeek(path):
    if not path.exists(): return []
    fields, rows = [], []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("#fields\t"): fields = line.split("\t")[1:]
        elif line and not line.startswith("#") and fields:
            vals = line.split("\t")
            if len(vals) == len(fields): rows.append(dict(zip(fields, vals)))
    return rows

def fp_vals(rows, col):
    return sorted({r.get(col, "-") for r in rows if r.get(col, "-") not in ("", "-")})

def get_cv(ts):
    ts = sorted(ts)
    iv = [ts[i] - ts[i - 1] for i in range(1, len(ts))]
    if not iv or statistics.mean(iv) == 0: return 0.0, 0.0, 999.0
    m = statistics.mean(iv)
    sd = statistics.pstdev(iv)
    return m, sd, sd / m

def scan_logs(target):
    d = target if target.is_dir() else target.parent
    ssl = read_zeek(target if target.is_file() else d / "ssl.log")
    http = read_zeek(d / "http.log")
    print(f"\n=== TLS-GUARD Scan ({d.name}) | SSL: {len(ssl)} | HTTP: {len(http)} ===")
    groups = defaultdict(list)
    for r in ssl:
        groups[(r.get("id.resp_h"), r.get("id.resp_p"), r.get("server_name", "-"))].append(float(r["ts"]))
    for (ip, port, sni), ts in groups.items():
        m, _, cv = get_cv(ts)
        flag = "BEACON" if len(ts) >= 3 and 1 <= m <= 1800 and cv <= 0.40 else ("BAD-TLD" if sni.endswith(BAD_TLDS) else "NORMAL")
        if flag != "NORMAL" or len(ts) >= 3:
            print(f"[{flag}] TLS {ip}:{port} ({sni}) | Flows: {len(ts)} | Mean: {m:.2f}s | CV: {cv:.3f}")
    for r in http:
        ua, host = r.get("user_agent", "-"), r.get("host", "-")
        if any(t in ua.lower() for t in BAD_UAS) or host.endswith(BAD_TLDS):
            print(f"[CRITICAL-UA] HTTP {r.get('id.resp_h')}:{r.get('id.resp_p')} ({host}) | UA: {ua[:45]}")

args = argparse.ArgumentParser()
args.add_argument("target")
t = args.parse_args().target
if t not in ("normal", "periodic"):
    scan_logs(Path(t).expanduser())
    raise SystemExit(0)

ep_rows = list(csv.DictReader((BASE / "results" / f"{t}_endpoint.csv").open(encoding="utf-8")))
zdir = BASE / "results" / f"{t}_zeek"
conn = {(r["id.orig_h"], str(int(r["id.orig_p"])), r["id.resp_h"], str(int(r["id.resp_p"]))): r for r in read_zeek(zdir / "conn.log")}
ssl = {(r["id.orig_h"], str(int(r["id.orig_p"])), r["id.resp_h"], str(int(r["id.resp_p"]))): r for r in read_zeek(zdir / "ssl.log")}

matched = [r for r in ep_rows if (r["src_ip"], str(int(r["src_port"])), r["dst_ip"], str(int(r["dst_port"]))) in conn]
unmatched = len(ep_rows) - len(matched)
matched.sort(key=lambda r: datetime.datetime.fromisoformat(r["timestamp_utc"]))
ts = [datetime.datetime.fromisoformat(r["timestamp_utc"]).timestamp() for r in matched]
mean_iv, sd_iv, cv = get_cv(ts)
periodic = len(matched) >= 5 and unmatched == 0 and cv <= 0.15

if len(matched) < 5: decision, risk, reason = "INSUFFICIENT_DATA", "unknown", "Fewer than five matched requests."
elif unmatched: decision, risk, reason = "INCOMPLETE_CORRELATION", "unknown", f"{unmatched} requests missing in conn.log."
elif periodic: decision, risk, reason = "REVIEW_PERIODIC_PATTERN", "review", f"Regular interval pattern (CV {cv:.3f})."
else: decision, risk, reason = "NO_STRONG_PERIODIC_PATTERN", "low", f"CV {cv:.3f} above 0.15 threshold."

ssl_m = [ssl[(r["src_ip"], str(int(r["src_port"])), r["dst_ip"], str(int(r["dst_port"])))] for r in matched if (r["src_ip"], str(int(r["src_port"])), r["dst_ip"], str(int(r["dst_port"]))) in ssl]
res = {
    "scenario_label_for_evaluation_only": sorted({r.get("scenario", "unknown") for r in ep_rows}),
    "endpoint_requests": len(ep_rows), "matched_conn_flows": len(matched),
    "unmatched_endpoint_requests": unmatched, "matched_ssl_flows": len(ssl_m),
    "processes": sorted({r.get("process", "unknown") for r in ep_rows}),
    "pids": sorted({r.get("pid", "unknown") for r in ep_rows}),
    "destination": ep_rows[0]["dst_ip"] + ":" + ep_rows[0]["dst_port"] if ep_rows else "unknown",
    "interval_count": max(0, len(ts) - 1),
    "mean_interval_seconds": round(mean_iv, 3) if len(ts) > 1 else None,
    "population_stddev_seconds": round(sd_iv, 3) if len(ts) > 1 else None,
    "coefficient_of_variation": round(cv, 3) if len(ts) > 1 else None,
    "unique_ja3": fp_vals(ssl_m, "ja3"), "unique_ja3s": fp_vals(ssl_m, "ja3s"),
    "unique_ja4": fp_vals(ssl_m, "ja4"), "unique_ja4s": fp_vals(ssl_m, "ja4s"),
    "decision": decision, "risk_level": risk, "reason": reason
}
out = BASE / "results" / f"{t}_alerts.json"
out.write_text(json.dumps(res, indent=2), encoding="utf-8")
print(json.dumps(res, indent=2))
print(f"Saved alert summary to {out}")

