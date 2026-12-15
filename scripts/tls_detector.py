import argparse
import csv
import datetime
import json
import statistics
from collections import defaultdict
from pathlib import Path

BASE = Path.home() / "tlsguard"

SUSPICIOUS_UAS = (
    "powershell", "curl", "wget", "python", "bitsadmin",
    "certutil", "mshta", "rundll32", "regsvr32", "winhttp"
)

SUSPICIOUS_TLDS = (
    ".click", ".top", ".xyz", ".tk", ".ml", ".ga", ".cf",
    ".gq", ".icu", ".buzz", ".monster", ".quest", ".sbs"
)


def read_zeek(path):
    if not path.exists():
        return []
    fields = []
    rows = []
    with path.open(encoding="utf-8", errors="ignore") as f:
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


def is_ip_only(host):
    if not host or host == "-":
        return True
    parts = host.split(".")
    return len(parts) == 4 and all(p.isdigit() for p in parts)


def has_suspicious_tld(domain):
    if not domain or domain == "-":
        return False
    d = domain.lower().strip()
    return any(d.endswith(tld) for tld in SUSPICIOUS_TLDS)


def evaluate_timing(items):
    items.sort(key=lambda x: float(x["ts"]))
    times = [float(x["ts"]) for x in items]
    intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
    if not intervals:
        return 0.0, 999.0, "SINGLE_FLOW"
    mean_iv = statistics.mean(intervals)
    std_iv = statistics.pstdev(intervals)
    cv = (std_iv / mean_iv) if mean_iv > 0 else 999.0

    if (1.0 <= mean_iv <= 1800.0) and (cv <= 0.15):
        return mean_iv, cv, "STRICT PERIODIC BEACON (HIGH RISK)"
    elif (1.0 <= mean_iv <= 1800.0) and (cv <= 0.40):
        return mean_iv, cv, "JITTERED BEACON PATTERN (SUSPICIOUS)"
    return mean_iv, cv, "IRREGULAR"


def analyze_directory_or_log(target_path):
    if target_path.is_dir():
        log_dir = target_path
        ssl_file = log_dir / "ssl.log"
    else:
        log_dir = target_path.parent
        ssl_file = target_path

    ssl_rows = read_zeek(ssl_file)
    http_rows = read_zeek(log_dir / "http.log")
    conn_rows = read_zeek(log_dir / "conn.log")

    print(f"\n=== TLS-GUARD v3 Hybrid Threat Scan: {log_dir} ===")
    print(f"=== Loaded -> SSL: {len(ssl_rows)} | HTTP: {len(http_rows)} | CONN: {len(conn_rows)} ===")

    alerts_found = 0

    if ssl_rows:
        print("\n--- [1] Encrypted TLS/SSL Traffic Analysis ---")
        ssl_groups = defaultdict(list)
        for r in ssl_rows:
            dst = f"{r.get('id.resp_h', '?')}:{r.get('id.resp_p', '?')}"
            sni = r.get("server_name", "-")
            ssl_groups[(r.get("id.orig_h", "?"), dst, sni)].append(r)

        for (src, dst, sni), items in sorted(ssl_groups.items(), key=lambda x: len(x[1]), reverse=True):
            ja4 = fingerprint_values(items, "ja4")
            ja4_str = ja4[0] if ja4 else "None"
            port = dst.split(":")[-1]
            no_sni = (sni == "-" or is_ip_only(sni))
            unusual_port = port not in ["443", "8443", "993", "995", "465"]
            bad_tld = has_suspicious_tld(sni)

            if len(items) >= 3:
                mean_iv, cv, status = evaluate_timing(items)
                if "BEACON" in status or no_sni or unusual_port or bad_tld:
                    alerts_found += 1
                    print(f"[!] TLS {src} -> {dst} ({sni}) | Flows: {len(items)} | Mean: {mean_iv:.2f}s | CV: {cv:.3f} | JA4: {ja4_str} -> {status}")
                else:
                    print(f"[ ] TLS {src} -> {dst} ({sni}) | Flows: {len(items)} | Mean: {mean_iv:.2f}s | CV: {cv:.3f} -> NORMAL")
            elif no_sni or unusual_port or bad_tld:
                alerts_found += 1
                reason = "SUSPICIOUS-TLD" if bad_tld else "NO-SNI/PORT"
                print(f"[!] TLS {src} -> {dst} ({sni}) [{reason}] | Flows: {len(items)} | JA4: {ja4_str}")

    if http_rows:
        print("\n--- [2] Unencrypted HTTP C2 / Loader Analysis ---")
        http_groups = defaultdict(list)
        for r in http_rows:
            dst = f"{r.get('id.resp_h', '?')}:{r.get('id.resp_p', '?')}"
            host = r.get("host", "-")
            http_groups[(r.get("id.orig_h", "?"), dst, host)].append(r)

        for (src, dst, host), items in sorted(http_groups.items(), key=lambda x: len(x[1]), reverse=True):
            uris = sorted({x.get("uri", "-") for x in items})[:2]
            uas = sorted({x.get("user_agent", "-") for x in items})
            ua_str = uas[0] if uas else "-"
            ip_host = is_ip_only(host)
            bad_tld = has_suspicious_tld(host)
            script_ua = any(tool in ua_str.lower() for tool in SUSPICIOUS_UAS)
            bad_uri = any(ext in str(uris).lower() for ext in [".exe", ".dll", ".ps1", ".bat", ".bin", ".dat", ".hta"])

            if script_ua or ip_host or bad_tld or bad_uri:
                alerts_found += 1
                reasons = []
                if script_ua:
                    reasons.append("SCRIPT-USER-AGENT")
                if ip_host:
                    reasons.append("IP-HOST")
                if bad_tld:
                    reasons.append("SUSPICIOUS-TLD")
                if bad_uri:
                    reasons.append("PAYLOAD-URI")
                tag = "+".join(reasons)
                print(f"[!] HTTP CRITICAL [{tag}]: {src} -> {dst} (Host: {host}) | URI: {uris} | UA: {ua_str}")
            elif len(items) >= 3:
                mean_iv, cv, status = evaluate_timing(items)
                if "BEACON" in status:
                    alerts_found += 1
                    print(f"[!] HTTP {src} -> {dst} (Host: {host}) | Flows: {len(items)} | Mean: {mean_iv:.2f}s | CV: {cv:.3f} -> {status}")

    if conn_rows:
        print("\n--- [3] Non-TLS / Raw Socket Beaconing (conn.log) ---")
        ssl_or_http_dsts = {f"{r.get('id.resp_h')}:{r.get('id.resp_p')}" for r in (ssl_rows + http_rows)}
        conn_groups = defaultdict(list)
        for r in conn_rows:
            proto = r.get("proto", "")
            port = r.get("id.resp_p", "")
            dst = f"{r.get('id.resp_h', '?')}:{port}"
            if proto == "tcp" and port not in ["53", "123", "137", "138", "139", "445"] and dst not in ssl_or_http_dsts:
                conn_groups[(r.get("id.orig_h", "?"), dst)].append(r)

        for (src, dst), items in sorted(conn_groups.items(), key=lambda x: len(x[1]), reverse=True):
            if len(items) >= 3:
                mean_iv, cv, status = evaluate_timing(items)
                if "BEACON" in status:
                    alerts_found += 1
                    print(f"[!] RAW-TCP {src} -> {dst} | Flows: {len(items)} | Mean: {mean_iv:.2f}s | CV: {cv:.3f} -> {status}")

    print(f"\n=== Scan Complete: {alerts_found} Suspicious / Malware Indicators Flagged ===\n")


parser = argparse.ArgumentParser()
parser.add_argument("target", help="Scenario ('normal' or 'periodic') OR path to Zeek log directory / ssl.log")
args = parser.parse_args()

if args.target not in ["normal", "periodic"]:
    target_path = Path(args.target).expanduser()
    if not target_path.exists():
        raise SystemExit(f"Path not found: {target_path}")
    analyze_directory_or_log(target_path)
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

