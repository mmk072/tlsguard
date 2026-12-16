import argparse
import csv
import datetime
import json
import statistics
from collections import defaultdict
from pathlib import Path

BASE = Path.home() / "tlsguard"


def read_zeek(path):
    fields = []
    rows = []
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("#fields\t"):
                fields = line.split("\t")[1:]
            elif not line or line.startswith("#"):
                continue
            elif fields:
                values = line.split("\t")
                if len(values) == len(fields):
                    rows.append(dict(zip(fields, values)))
    return rows


def flow_key(src_ip, src_port, dst_ip, dst_port):
    return str(src_ip), str(int(src_port)), str(dst_ip), str(int(dst_port))


def zeek_key(row):
    return flow_key(row["id.orig_h"], row["id.orig_p"], row["id.resp_h"], row["id.resp_p"])


def fingerprint_values(rows, name):
    values = set()
    for row in rows:
        value = row.get(name, "-")
        if value and value != "-":
            values.add(value)
    return sorted(values)


def analyze_ssl_log(ssl_file):
    rows = read_zeek(ssl_file)
    if not rows:
        raise SystemExit("ssl.log contains no TLS rows.")

    groups = defaultdict(list)
    for r in rows:
        dst = f"{r.get('id.resp_h', '?')}:{r.get('id.resp_p', '?')}"
        sni = r.get("server_name", "-")
        key = (r.get("id.orig_h", "?"), dst, sni)
        groups[key].append(r)

    print(f"\n=== TLS-GUARD Offline Scan: {ssl_file.name} (Total TLS Flows: {len(rows)}) ===")
    found_periodic = False
    for (src, dst, sni), items in sorted(groups.items(), key=lambda x: len(x[1]), reverse=True):
        if len(items) < 5:
            continue
        items.sort(key=lambda x: float(x["ts"]))
        times = [float(x["ts"]) for x in items]
        intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
        mean_iv = statistics.mean(intervals)
        std_iv = statistics.pstdev(intervals)
        cv = (std_iv / mean_iv) if mean_iv > 0 else 999.0
        is_periodic = (2.0 <= mean_iv <= 900.0) and (cv <= 0.15)
        status = "PERIODIC PATTERN (REVIEW)" if is_periodic else "NORMAL / IRREGULAR"
        if is_periodic:
            found_periodic = True
        ja4 = fingerprint_values(items, "ja4")
        ja4_str = ja4[0] if ja4 else "Not recorded"
        print(f"Destination: {dst} ({sni}) | Flows: {len(items)} | Mean: {mean_iv:.2f}s | CV: {cv:.3f} | JA4: {ja4_str} -> [{status}]")

    if not found_periodic:
        print("Summary: No strict periodic beaconing detected (all multi-flow destinations had irregular timing).")


parser = argparse.ArgumentParser()
parser.add_argument("target", help="Scenario ('normal' or 'periodic') OR direct path to an ssl.log file")
args = parser.parse_args()

if args.target not in ["normal", "periodic"]:
    target_path = Path(args.target).expanduser()
    if not target_path.exists():
        raise SystemExit(f"File not found: {target_path}")
    analyze_ssl_log(target_path)
    raise SystemExit(0)

endpoint_path = BASE / "results" / f"{args.target}_endpoint.csv"
zeek_dir = BASE / "results" / f"{args.target}_zeek"
conn_path = zeek_dir / "conn.log"
ssl_path = zeek_dir / "ssl.log"

required = [endpoint_path, conn_path, ssl_path]
missing = [str(path) for path in required if not path.exists()]
if missing:
    raise SystemExit("Required input file missing: " + ", ".join(missing))

with endpoint_path.open(newline="", encoding="utf-8") as f:
    endpoint_rows = list(csv.DictReader(f))

if not endpoint_rows:
    raise SystemExit("Endpoint CSV contains no data rows")

conn_rows = read_zeek(conn_path)
ssl_rows = read_zeek(ssl_path)
conn_by_key = {zeek_key(row): row for row in conn_rows}
ssl_by_key = {zeek_key(row): row for row in ssl_rows}

matched = []
unmatched = []
for row in endpoint_rows:
    key = flow_key(row["src_ip"], row["src_port"], row["dst_ip"], row["dst_port"])
    conn = conn_by_key.get(key)
    if conn is None:
        unmatched.append(row)
    else:
        matched.append({"endpoint": row, "conn": conn, "ssl": ssl_by_key.get(key)})

matched.sort(key=lambda item: datetime.datetime.fromisoformat(item["endpoint"]["timestamp_utc"]))
times = [datetime.datetime.fromisoformat(item["endpoint"]["timestamp_utc"]) for item in matched]
intervals = [(times[i] - times[i - 1]).total_seconds() for i in range(1, len(times))]
mean_interval = statistics.mean(intervals) if intervals else None
stddev_interval = statistics.pstdev(intervals) if intervals else None
coefficient_variation = stddev_interval / mean_interval if intervals and mean_interval else None
periodic_pattern = len(matched) >= 5 and coefficient_variation is not None and coefficient_variation <= 0.15

labels = sorted({row.get("scenario", "unknown") for row in endpoint_rows})
processes = sorted({row.get("process", "unknown") for row in endpoint_rows})
pids = sorted({row.get("pid", "unknown") for row in endpoint_rows})
ssl_matched = [item["ssl"] for item in matched if item["ssl"] is not None]
ja3_values = fingerprint_values(ssl_matched, "ja3")
ja3s_values = fingerprint_values(ssl_matched, "ja3s")
ja4_values = fingerprint_values(ssl_matched, "ja4")
ja4s_values = fingerprint_values(ssl_matched, "ja4s")

if len(matched) < 5:
    decision = "INSUFFICIENT_DATA"
    risk_level = "unknown"
    reason = "Fewer than five endpoint requests matched Zeek connection records; no behavior decision was made."
elif unmatched:
    decision = "INCOMPLETE_CORRELATION"
    risk_level = "unknown"
    reason = f"{len(unmatched)} endpoint requests did not match conn.log; no behavior decision was made."
elif periodic_pattern:
    decision = "REVIEW_PERIODIC_PATTERN"
    risk_level = "review"
    reason = f"{len(matched)} matched HTTPS requests had a regular interval pattern with coefficient of variation {coefficient_variation:.3f}. This is a behavior cue for analyst review, not proof of malware."
else:
    decision = "NO_STRONG_PERIODIC_PATTERN"
    risk_level = "low"
    reason = f"{len(matched)} matched HTTPS requests did not meet the periodicity threshold of coefficient of variation at or below 0.15."

result = {
    "scenario_label_for_evaluation_only": labels,
    "endpoint_requests": len(endpoint_rows),
    "matched_conn_flows": len(matched),
    "unmatched_endpoint_requests": len(unmatched),
    "matched_ssl_flows": len(ssl_matched),
    "processes": processes,
    "pids": pids,
    "destination": endpoint_rows[0].get("dst_ip", "unknown") + ":" + endpoint_rows[0].get("dst_port", "unknown"),
    "interval_count": len(intervals),
    "mean_interval_seconds": round(mean_interval, 3) if mean_interval is not None else None,
    "population_stddev_seconds": round(stddev_interval, 3) if stddev_interval is not None else None,
    "coefficient_of_variation": round(coefficient_variation, 3) if coefficient_variation is not None else None,
    "unique_ja3": ja3_values,
    "unique_ja3s": ja3s_values,
    "unique_ja4": ja4_values,
    "unique_ja4s": ja4s_values,
    "decision": decision,
    "risk_level": risk_level,
    "reason": reason
}

output_path = BASE / "results" / f"{args.target}_alerts.json"
output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
print(json.dumps(result, indent=2))
print(f"Saved alert summary to {output_path}")
