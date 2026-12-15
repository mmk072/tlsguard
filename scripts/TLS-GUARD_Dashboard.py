#!/usr/bin/env python3
"""TLS-GUARD local demo dashboard.

This local project dashboard separates synthetic validation from live Zeek
metadata. Optional Ubuntu-host nftables blocking is explicitly opt-in and is
not a production malware verdict or a GNS3 router firewall.
"""
from __future__ import annotations

import csv
import json
import ipaddress
import os
import re
import shutil
import signal
import shlex
import subprocess
import threading
import time
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

BASE = Path.home() / "tlsguard"
SCRIPTS = BASE / "scripts"
RESULTS = BASE / "results"
LAUNCHER = SCRIPTS / "tls_guard_demo.sh"
HOST = "127.0.0.1"  # Keep the dashboard private to this Ubuntu machine.
PORT = 8765
LIVE_INTERFACE = "ens33"  # Confirmed from the Ubuntu VM interface listing.
CONFIG_DIR = BASE / "config"
BLOCK_HELPER = "/usr/local/bin/tlsguard-block"
BLOCK_TTL = "2m"  # Very short-lived, host-only lab blocks.

state_lock = threading.Lock()
live_proc = None
live_stop_requested = False
state = {
    "busy": False,
    "status": "Ready. Choose a controlled lab test.",
    "logs": [],
    "revision": 0,
    "started_at": None,
    "finished_at": None,
    "exit_code": None,
    "live_active": False,
    "live_status": "Stopped",
    "live_events": [],
    "live_flows": [],
    "live_flow_count": 0,
    "live_peers": [],
    "lab_events": [],
    "auto_block": False,  # Explicitly opt in from the dashboard; never auto-enable.
    "blocks": [],
}


def log_line(text: str) -> None:
    """Add one line of demo output to the dashboard's small in-memory log."""
    text = text.rstrip()
    if not text:
        return
    with state_lock:
        state["logs"].append(text[-500:])
        state["logs"] = state["logs"][-80:]


def read_event(scenario: str) -> dict | None:
    """Read the existing detector JSON and add endpoint IPs for display."""
    result_path = RESULTS / f"{scenario}_alerts.json"
    endpoint_path = RESULTS / f"{scenario}_endpoint.csv"
    if not result_path.is_file():
        return None
    try:
        result = json.loads(result_path.read_text(encoding="utf-8"))
        first_row = {}
        if endpoint_path.is_file():
            with endpoint_path.open(newline="", encoding="utf-8") as handle:
                first_row = next(csv.DictReader(handle), {}) or {}
        fingerprints = []
        for name in ("unique_ja3", "unique_ja4"):
            values = result.get(name) or []
            fingerprints.extend(f"{name.replace('unique_', '').upper()}: {value}" for value in values)
        return {
            "scenario": scenario,
            "decision": result.get("decision", "UNKNOWN"),
            "risk_level": result.get("risk_level", "unknown"),
            "reason": result.get("reason", "No explanation recorded."),
            "source_ip": first_row.get("src_ip", "not recorded"),
            "destination": result.get("destination") or (
                f"{first_row.get('dst_ip', 'not recorded')}:{first_row.get('dst_port', '?')}"
            ),
            "fingerprints": fingerprints or ["No fingerprint value recorded"],
            "matched": result.get("matched_conn_flows", 0),
            "unmatched": result.get("unmatched_endpoint_requests", 0),
            "cv": result.get("coefficient_of_variation"),
            "updated": datetime.fromtimestamp(result_path.stat().st_mtime, timezone.utc).isoformat(),
        }
    except (OSError, ValueError, csv.Error) as exc:
        return {"scenario": scenario, "decision": "READ_ERROR", "reason": str(exc)}


def read_domain_allowlist() -> set[str]:
    """Fail safe: no SNI or a missing allowlist means do not auto-block."""
    defaults = {"google.com", "googleapis.com", "gstatic.com", "googlevideo.com",
                "youtube.com", "ytimg.com", "ggpht.com", "googleusercontent.com",
                "ubuntu.com", "canonical.com"}
    path = CONFIG_DIR / "allowlist_sni.txt"
    if not path.is_file():
        return defaults | {"__ALLOW_ALL_IF_CONFIG_MISSING__"}
    try:
        entries = {line.strip().lower().lstrip(".") for line in path.read_text(encoding="utf-8").splitlines()
                   if line.strip() and not line.lstrip().startswith("#")}
        return defaults | entries
    except OSError:
        return defaults | {"__ALLOW_ALL_IF_CONFIG_MISSING__"}


def is_allowlisted_sni(sni: str) -> bool:
    name = (sni or "").strip().lower().rstrip(".")
    # Unknown/missing SNI is fail-closed for blocking.
    if not name or name in {"-", "(empty)", "not logged", "none"}:
        return True
    domains = read_domain_allowlist()
    if "__ALLOW_ALL_IF_CONFIG_MISSING__" in domains:
        return True
    return any(name == domain or name.endswith("." + domain) for domain in domains)


def read_fingerprint_watchlist() -> set[str]:
    path = CONFIG_DIR / "fingerprint_watchlist.txt"
    try:
        return {line.strip().lower() for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")}
    except OSError:
        return set()


def call_block_helper(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["sudo", "-n", BLOCK_HELPER, *args], capture_output=True,
                          text=True, timeout=10)


def maybe_block(dst_ip: str, sni: str, reason: str) -> None:
    """Optional host-only block, only for public IPv4 and explicit dashboard opt-in."""
    try:
        ip = ipaddress.ip_address(dst_ip)
    except ValueError:
        log_line("AUTO-BLOCK refused: invalid destination IP.")
        return
    if ip.version != 4 or not ip.is_global:
        log_line(f"AUTO-BLOCK refused non-public destination {ip}.")
        return
    if is_allowlisted_sni(sni):
        log_line(f"AUTO-BLOCK skipped allowlisted/unknown SNI {sni or '(missing)'}.")
        return
    with state_lock:
        now = time.time()
        state["blocks"] = [item for item in state["blocks"] if item.get("expires_at", 0) > now]
        enabled = state["auto_block"]
        already_listed = any(item.get("ip") == str(ip) for item in state["blocks"])
    if not enabled:
        log_line(f"AUTO-BLOCK off; review only for {ip} ({reason}).")
        return
    if already_listed:
        return
    try:
        result = call_block_helper("add", str(ip), BLOCK_TTL)
        ok = result.returncode == 0
        detail = (result.stderr or result.stdout).strip()
    except Exception as exc:
        ok, detail = False, str(exc)
    entry = {"ip": str(ip), "sni": sni or "(missing)", "reason": reason,
             "status": f"BLOCKED · expires in {BLOCK_TTL}" if ok else f"BLOCK FAILED · {detail[:120]}",
             "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).timestamp(),
             "time": datetime.now(timezone.utc).strftime("%H:%M:%S UTC")}
    with state_lock:
        state["blocks"].append(entry)
        state["revision"] += 1
    log_line(f"{entry['status']}: {ip} / {sni or '(missing)'} ({reason})")


def remove_block(dst_ip: str) -> tuple[bool, str]:
    try:
        ip = ipaddress.ip_address(dst_ip)
        if ip.version != 4:
            return False, "Only IPv4 block entries are supported."
        result = call_block_helper("del", str(ip))
        ok = result.returncode == 0
        message = (result.stderr or result.stdout).strip()
    except Exception as exc:
        ok, message = False, str(exc)
    with state_lock:
        state["blocks"] = [item for item in state["blocks"] if item.get("ip") != dst_ip]
        state["revision"] += 1
    return ok, message


def snapshot() -> dict:
    with state_lock:
        copied = dict(state)
        copied["logs"] = list(state["logs"])
        copied["blocks"] = [dict(item) for item in state["blocks"]
                             if item.get("expires_at", 0) > time.time()]
        copied["auto_block"] = bool(state["auto_block"])
    # Keep live capture results separate from offline/synthetic lab results.
    # If a live session has results, never mix in an older 8-request lab card.
    copied["events"] = list(copied["live_events"][-20:] if copied["live_events"] else copied["lab_events"])
    copied["live_flows"] = list(copied["live_flows"][-30:])
    return copied


def run_demo(choice: str) -> None:
    """Run the existing menu-driven launcher, sending its menu choice safely."""
    with state_lock:
        state["busy"] = True
        state["status"] = f"Running {choice} lab test…"
        state["started_at"] = datetime.now(timezone.utc).isoformat()
        state["finished_at"] = None
        state["exit_code"] = None
        state["logs"] = []
        state["lab_events"] = []
        state["live_events"] = []
        state["live_flows"] = []
        state["live_flow_count"] = 0
        state["live_peers"] = []
    log_line("Starting the existing TLS-GUARD demo launcher.")
    log_line("This test uses the labelled benign normal/periodic scenarios.")
    try:
        proc = subprocess.Popen(
            ["bash", str(LAUNCHER)],
            cwd=str(BASE),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env=os.environ.copy(),
        )
        assert proc.stdin is not None
        proc.stdin.write({"normal": "1\n", "periodic": "2\n", "both": "3\n"}[choice])
        proc.stdin.close()
        assert proc.stdout is not None
        for line in proc.stdout:
            log_line(line)
        code = proc.wait()
        with state_lock:
            state["exit_code"] = code
            state["status"] = "Demo complete." if code == 0 else f"Demo ended with error (exit {code})."
    except Exception as exc:  # Surface actionable errors in the UI.
        log_line(f"Could not run demo: {exc}")
        with state_lock:
            state["exit_code"] = -1
            state["status"] = f"Could not run demo: {exc}"
    finally:
        with state_lock:
            successful = state["exit_code"] == 0
        scenarios = {"normal": ["normal"], "periodic": ["periodic"], "both": ["normal", "periodic"]}[choice]
        fresh_events = [event for scenario in scenarios
                        if successful and (event := read_event(scenario)) is not None]
        with state_lock:
            state["lab_events"] = fresh_events
            state["busy"] = False
            state["finished_at"] = datetime.now(timezone.utc).isoformat()
            state["revision"] += 1


def list_project_scripts() -> list[str]:
    """Only expose trusted Python/shell scripts in the project's scripts folder."""
    if not SCRIPTS.is_dir():
        return []
    excluded = {"tls_guard_dashboard.py", "tls-guard_dashboard.py", "tls_guard_demo.sh"}
    return sorted(p.name for p in SCRIPTS.iterdir()
                  if p.is_file() and p.suffix.lower() in {".py", ".sh"}
                  and p.name.lower() not in excluded)


def run_project_script(name: str, arg_text: str) -> None:
    """Run one user-selected project script without invoking a shell for its args."""
    with state_lock:
        state["busy"] = True
        state["status"] = f"Running project script: {name}"
        state["started_at"] = datetime.now(timezone.utc).isoformat()
        state["finished_at"] = None
        state["exit_code"] = None
        state["logs"] = []
        state["lab_events"] = []
        state["live_events"] = []
        state["live_flows"] = []
        state["live_flow_count"] = 0
        state["live_peers"] = []
    try:
        if name not in list_project_scripts():
            raise ValueError("Choose a .py or .sh file from ~/tlsguard/scripts.")
        script = (SCRIPTS / name).resolve()
        if script.parent != SCRIPTS.resolve() or script.suffix.lower() not in {".py", ".sh"}:
            raise ValueError("Script path/type is not allowed.")
        args = shlex.split(arg_text or "")
        cmd = (["python3", str(script)] if script.suffix.lower() == ".py"
               else ["bash", str(script)]) + args
        log_line("Running: " + " ".join(shlex.quote(part) for part in cmd))
        completed = subprocess.run(cmd, cwd=str(BASE), text=True, capture_output=True, timeout=300)
        output = (completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")
        for line in output.splitlines()[-120:]:
            log_line(line)
        with state_lock:
            state["exit_code"] = completed.returncode
            state["status"] = "Script finished." if completed.returncode == 0 else f"Script exited with code {completed.returncode}."
        # The offline validator writes its own labelled normal/periodic JSON.
        # Surface only the scenario explicitly requested in this fresh run.
        if completed.returncode == 0 and Path(name).name.lower() == "tls_detector.py":
            scenario = next((arg.lower() for arg in args if arg.lower() in {"normal", "periodic"}), None)
            event = read_event(scenario) if scenario else None
            if event:
                event["scenario"] = f"LAB VALIDATION · {scenario.upper()} (synthetic/offline)"
                with state_lock:
                    state["lab_events"] = [event]
                    state["revision"] += 1
    except subprocess.TimeoutExpired:
        with state_lock:
            state["exit_code"] = -2
            state["status"] = "Script stopped: 5-minute safety limit reached."
        log_line("Script exceeded the 5-minute limit and was stopped.")
    except Exception as exc:
        with state_lock:
            state["exit_code"] = -1
            state["status"] = f"Script error: {exc}"
        log_line(f"Script error: {exc}")
    finally:
        with state_lock:
            state["busy"] = False
            state["finished_at"] = datetime.now(timezone.utc).isoformat()
            state["revision"] += 1


def read_live_zeek(path: Path) -> list[dict]:
    """Read the current Zeek tab-separated log, including its #fields header."""
    if not path.is_file():
        return []
    fields = []
    rows = []
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.rstrip("\n")
                if line.startswith("#fields\t"):
                    fields = line.split("\t")[1:]
                elif line and not line.startswith("#") and fields:
                    values = line.split("\t")
                    if len(values) == len(fields):
                        rows.append(dict(zip(fields, values)))
    except OSError:
        return []
    return rows


def live_fingerprint_summary(rows: list[dict]) -> list[str]:
    """Collect observed fingerprint strings from the recent live-flow sample."""
    counts: dict[tuple[str, str], int] = {}
    missing = {"", "-", "(empty)", "not loaded", "none", "null"}
    for row in rows:
        for field in ("ja3", "ja3s", "ja4", "ja4s"):
            value = str(row.get(field, "")).strip()
            if value.lower() in missing:
                continue
            key = (field.upper(), value)
            counts[key] = counts.get(key, 0) + 1
    if not counts:
        return ["No JA3/JA4 values in the recent live-flow sample."]
    return [f"{name} (seen {count}x): {value}" for (name, value), count in
            sorted(counts.items(), key=lambda item: (-item[1], item[0][0], item[0][1]))[:12]]


def make_live_summary(flow_count: int, peers: list[str], cues: list[dict], source_ip: str = "not recorded", fingerprints: list[str] | None = None) -> dict:
    timing_seen = any(e.get("decision") == "REVIEW_PERIODIC_PATTERN" for e in cues)
    watchlist_seen = any(e.get("decision") == "FINGERPRINT_WATCHLIST_MATCH" for e in cues)
    cue_note = " A repeated-timing review cue was raised." if timing_seen else " No repeated-timing cue has met the review threshold so far."
    if watchlist_seen:
        cue_note += " An exact fingerprint-watchlist match was also recorded."
    return {
        "scenario": "LIVE SESSION REPORT · OBSERVED ZEEK TRAFFIC",
        "decision": "OBSERVED_TLS_METADATA",
        "risk_level": "info",
        "reason": f"Live Zeek captured {flow_count} TLS flow(s) across {len(peers)} remote peer(s). Timing review is based only on repeated flows to the same peer.{cue_note} This is metadata analysis, not a malware verdict.",
        "source_ip": source_ip,
        "destination": f"{len(peers)} remote peer(s)",
        "fingerprints": fingerprints or ["No JA3/JA4 values in the recent live-flow sample."],
        "matched": flow_count,
        "unmatched": 0,
        "cv": None,
        "updated": datetime.now(timezone.utc).isoformat(),
    }


def start_live_monitor() -> None:
    """Run Zeek live on ens33 and review regular intervals in observed TLS flows."""
    global live_proc, live_stop_requested
    live_stop_requested = False
    with state_lock:
        state["live_active"] = True
        state["live_status"] = f"Starting Zeek on {LIVE_INTERFACE}…"
        state["auto_block"] = False  # Require explicit opt-in each live session.
        state["live_events"] = []
        state["lab_events"] = []
        state["live_flows"] = []
        state["live_flow_count"] = 0
        state["live_peers"] = []
        state["logs"] = []
    if not Path(f"/sys/class/net/{LIVE_INTERFACE}").exists():
        with state_lock:
            state["live_status"] = f"Interface {LIVE_INTERFACE} not found."
            state["live_active"] = False
        return
    zeek_binary = shutil.which("zeek")
    if not zeek_binary:
        with state_lock:
            state["live_status"] = "Zeek is not installed or not on PATH."
            state["live_active"] = False
        return
    try:
        # Zeek runs as the normal user with CAP_NET_RAW granted once by the
        # separate setup helper; the web request never invokes sudo.
        live_dir = BASE / "results" / "live" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        live_dir.mkdir(parents=True, exist_ok=True)
        console_path = live_dir / "zeek-console.log"
        with console_path.open("w", encoding="utf-8") as console_file:
            # Load the site policy explicitly: this CLI invocation does not
            # automatically load local.zeek, where @load packages is configured.
            proc = subprocess.Popen(
                [zeek_binary, "-C", "-i", LIVE_INTERFACE, "local"],
                cwd=str(live_dir), stdout=console_file, stderr=subprocess.STDOUT,
                text=True, start_new_session=True,
            )
        live_proc = proc
        time.sleep(1.0)
        if proc.poll() is not None:
            details = console_path.read_text(encoding="utf-8", errors="replace")[-1500:]
            with state_lock:
                state["live_status"] = f"Zeek exited immediately (code {proc.returncode}). See console log."
                state["live_active"] = False
            log_line(f"Zeek exited immediately. Console output: {details or '(empty)'}")
            return
        with state_lock:
            state["live_status"] = f"Monitoring {LIVE_INTERFACE} with Zeek TLS metadata."
            state["revision"] += 1
        log_line(f"Live Zeek started on {LIVE_INTERFACE}; monitoring this Ubuntu VM only.")
        log_line(f"Zeek metadata logs: {live_dir}")
        last_event_keys = set()
        seen_flow_uids = set()
        while not live_stop_requested and proc.poll() is None:
            conn_rows = read_live_zeek(live_dir / "conn.log")
            ssl_rows = read_live_zeek(live_dir / "ssl.log")
            ssl_by_uid = {row.get("uid"): row for row in ssl_rows if row.get("uid")}
            conn_by_uid = {row.get("uid"): row for row in conn_rows if row.get("uid")}
            for uid, ssl_row in ssl_by_uid.items():
                if uid in seen_flow_uids or uid not in conn_by_uid:
                    continue
                conn_row = conn_by_uid[uid]
                seen_flow_uids.add(uid)
                flow = {
                    "time": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
                    "source": f"{conn_row.get('id.orig_h', '?')}:{conn_row.get('id.orig_p', '?')}",
                    "destination": f"{conn_row.get('id.resp_h', '?')}:{conn_row.get('id.resp_p', '?')}",
                    "tls_version": ssl_row.get("version", "not logged"),
                    "server_name": ssl_row.get("server_name", "not logged") or "not logged",
                    "ja3": ssl_row.get("ja3", "not loaded"),
                    "ja3s": ssl_row.get("ja3s", "not loaded"),
                    "ja4": ssl_row.get("ja4", "not loaded"),
                    "ja4s": ssl_row.get("ja4s", "not loaded"),
                }
                with state_lock:
                    state["live_flows"].append(flow)
                    state["live_flows"] = state["live_flows"][-30:]
                    state["live_flow_count"] += 1
                    peer = conn_row.get("id.resp_h", "?")
                    if peer not in state["live_peers"]:
                        state["live_peers"].append(peer)
                watchlist = read_fingerprint_watchlist()
                matches = [(name, ssl_row.get(name, "")) for name in ("ja3", "ja4", "ja4s")
                           if ssl_row.get(name) and ssl_row.get(name, "").lower() in watchlist]
                for field, value in matches:
                    event = {
                        "scenario": "LIVE FINGERPRINT WATCHLIST MATCH",
                        "decision": "FINGERPRINT_WATCHLIST_MATCH",
                        "risk_level": "review",
                        "reason": f"Exact {field.upper()} match in the local watchlist. This is a review cue, not proof of malware.",
                        "source_ip": conn_row.get("id.orig_h", "not recorded"),
                        "destination": f"{conn_row.get('id.resp_h', '?')}:{conn_row.get('id.resp_p', '?')}",
                        "fingerprints": [f"{field.upper()}: {value}"],
                        "matched": 1, "unmatched": 0, "cv": None,
                        "updated": datetime.now(timezone.utc).isoformat(),
                    }
                    with state_lock:
                        if not any(e.get("decision") == event["decision"] and e.get("destination") == event["destination"] and e.get("fingerprints") == event["fingerprints"] for e in state["live_events"]):
                            state["live_events"].append(event)
                            state["live_events"] = state["live_events"][-20:]
                            state["revision"] += 1
                    log_line(f"LIVE FINGERPRINT WATCHLIST REVIEW: {field.upper()} matched at {conn_row.get('id.resp_h', '?')}.")
                    maybe_block(conn_row.get("id.resp_h", ""), flow.get("server_name", ""), f"watchlist {field.upper()} match")
            grouped = {}
            for row in conn_rows:
                uid = row.get("uid")
                if uid not in ssl_by_uid:
                    continue
                try:
                    stamp = float(row["ts"])
                    src, dst, dst_port = row["id.orig_h"], row["id.resp_h"], row["id.resp_p"]
                except (KeyError, ValueError):
                    continue
                grouped.setdefault((src, dst, dst_port), []).append((stamp, uid))
            for key, observations in grouped.items():
                observations.sort(key=lambda item: item[0])
                observations = observations[-12:]
                if len(observations) < 6:
                    continue
                stamps = [item[0] for item in observations]
                intervals = [stamps[i] - stamps[i - 1] for i in range(1, len(stamps))]
                mean = sum(intervals) / len(intervals)
                if mean < 2.0 or mean > 900.0:
                    continue
                variance = sum((value - mean) ** 2 for value in intervals) / len(intervals)
                cv = (variance ** 0.5) / mean
                if cv > 0.15:
                    continue
                event_key = (key, int(stamps[-1] // 60))
                if event_key in last_event_keys:
                    continue
                last_event_keys.add(event_key)
                src, dst, dst_port = key
                ssl_row = ssl_by_uid.get(observations[-1][1], {})
                fingerprints = [f"{field.upper()}: {ssl_row[field]}" for field in ("ja3", "ja3s", "ja4", "ja4s")
                                if ssl_row.get(field) and ssl_row[field] != "-"]
                if not fingerprints:
                    fingerprints = ["JA3/JA4 not loaded in live mode"]
                event = {
                    "scenario": f"LIVE TLS on {LIVE_INTERFACE}",
                    "decision": "REVIEW_PERIODIC_PATTERN",
                    "risk_level": "review",
                    "reason": f"Zeek observed {len(observations)} TLS connections from this VM to {dst}:{dst_port} with interval CV {cv:.3f}. This is a timing review cue, not proof of malware or fingerprint spoofing.",
                    "source_ip": src,
                    "destination": f"{dst}:{dst_port}",
                    "fingerprints": fingerprints,
                    "matched": len(observations),
                    "unmatched": 0,
                    "cv": round(cv, 3),
                    "updated": datetime.now(timezone.utc).isoformat(),
                    "event_key": event_key,
                }
                with state_lock:
                    state["live_events"].append(event)
                    state["live_events"] = state["live_events"][-20:]
                    state["revision"] += 1
                log_line(f"LIVE REVIEW cue: {src} -> {dst}:{dst_port}; CV={cv:.3f}.")
                maybe_block(dst, ssl_row.get("server_name", ""), f"repeated TLS timing cue CV={cv:.3f}")
            with state_lock:
                flow_count = state["live_flow_count"]
                peers = list(state["live_peers"])
                cues = [e for e in state["live_events"] if e.get("decision") in {"REVIEW_PERIODIC_PATTERN", "FINGERPRINT_WATCHLIST_MATCH"}]
                observed_rows = list(state["live_flows"])
                source_ip = observed_rows[-1].get("source", "not recorded").rsplit(":", 1)[0] if observed_rows else "not recorded"
                fingerprints = live_fingerprint_summary(observed_rows)
                summary = make_live_summary(flow_count, peers, cues, source_ip, fingerprints)
                state["live_events"] = cues[-19:] + [summary]
                state["revision"] += 1
            time.sleep(2)
        if proc.poll() is not None and not live_stop_requested:
            details = console_path.read_text(encoding="utf-8", errors="replace")[-1500:]
            with state_lock:
                state["live_status"] = f"Zeek stopped unexpectedly (code {proc.returncode}). See console log."
            log_line(f"Zeek output: {details or '(empty)'}")
        else:
            with state_lock:
                state["live_status"] = "Monitor stopped."
    except Exception as exc:
        with state_lock:
            state["live_status"] = f"Live monitor error: {exc}"
        log_line(f"Live monitor error: {exc}")
    finally:
        # Always leave a session-only observation in Latest Results when Zeek
        # saw TLS, even if no repeated-timing cue crossed the review threshold.
        with state_lock:
            flow_count = state["live_flow_count"]
            peers = list(state["live_peers"])
            cues = [e for e in state["live_events"] if e.get("decision") == "REVIEW_PERIODIC_PATTERN"]
            observed = list(state["live_flows"])
            source_ip = observed[-1].get("source", "not recorded").rsplit(":", 1)[0] if observed else "not recorded"
        if flow_count:
            fingerprints = live_fingerprint_summary(observed)
            summary = make_live_summary(flow_count, peers, cues, source_ip, fingerprints)
            with state_lock:
                state["live_events"] = cues[-19:] + [summary]
                state["revision"] += 1
        if live_proc is not None and live_proc.poll() is None:
            try:
                os.killpg(live_proc.pid, signal.SIGINT)
                live_proc.wait(timeout=8)
            except Exception:
                try:
                    live_proc.kill()
                except Exception:
                    pass
        live_proc = None
        with state_lock:
            state["live_active"] = False


def stop_live_monitor() -> None:
    global live_stop_requested
    live_stop_requested = True
    proc = live_proc
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
    with state_lock:
        state["live_status"] = "Stopping live monitor…"


PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TLS-GUARD | Lab Dashboard</title>
<style>
:root{color-scheme:dark;--bg:#0a1020;--panel:#121d31;--line:#263650;--muted:#a8b7cc;--text:#f1f5fb;--cyan:#5ce1e6;--red:#ff455d;--green:#6be3ad;--amber:#ffd166}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 10% 0,#172644,var(--bg) 42%);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1120px;margin:auto;padding:32px 20px 60px}.top{display:flex;justify-content:space-between;align-items:center;gap:16px;border-bottom:1px solid var(--line);padding-bottom:20px}.brand{display:flex;align-items:center;gap:13px}.mark{width:44px;height:44px;border-radius:14px;background:linear-gradient(145deg,#4ce2df,#6296ff);color:#06101f;display:grid;place-items:center;font-size:22px;font-weight:900}.eyebrow{color:var(--cyan);font-size:11px;font-weight:800;letter-spacing:.16em}.sub{color:var(--muted);margin-top:2px}h1{font-size:22px;margin:0}h2{font-size:16px;margin:0 0 14px}.pill{border:1px solid var(--line);padding:7px 11px;border-radius:30px;color:var(--green);font-size:12px;font-weight:700}.grid{display:grid;grid-template-columns:1.25fr .75fr;gap:16px;margin-top:20px}.card{background:linear-gradient(180deg,rgba(21,33,54,.97),rgba(16,27,46,.97));border:1px solid var(--line);border-radius:18px;padding:19px;box-shadow:0 14px 38px #0002}.wide{grid-column:1/-1}.buttons{display:flex;gap:10px;flex-wrap:wrap}.btn{border:1px solid #39516f;background:#1d2c46;color:var(--text);padding:11px 15px;border-radius:11px;font-weight:750;cursor:pointer}.btn:hover{border-color:var(--cyan);transform:translateY(-1px)}.btn:disabled{opacity:.45;cursor:not-allowed;transform:none}.btn.primary{background:var(--cyan);border-color:var(--cyan);color:#06121e}.btn.sound{background:#25354e}.hint{color:var(--muted);font-size:13px;margin:13px 0 0}.state{margin-top:14px;color:var(--cyan);font-weight:700}.warning{border-left:3px solid var(--amber);padding:10px 12px;background:#392e173d;color:#ffe3a0;border-radius:7px;font-size:13px;margin-top:14px}.notice{border-left:3px solid var(--cyan);padding:10px 12px;background:#102b354f;color:#d3f9f8;border-radius:7px;font-size:13px;margin-top:14px}.alert{border:1px solid #852a3b;background:linear-gradient(120deg,#391926,#24192c);border-radius:14px;padding:16px;margin:12px 0}.alert h3{color:#ff7685;margin:0 0 7px;font-size:15px}.alert p{margin:5px 0;color:#f5dfe3}.low{color:var(--green)}.meta{color:var(--muted);font-size:13px}.log{height:190px;overflow:auto;background:#080e19;border:1px solid var(--line);border-radius:10px;padding:12px;font:12px/1.6 ui-monospace,monospace;color:#c6d6e9;white-space:pre-wrap}.empty{color:var(--muted);font-size:14px}.footer{color:var(--muted);font-size:12px;margin-top:17px}.badge{display:inline-block;border-radius:20px;background:#4a1e2b;color:#ffabb6;padding:3px 8px;font-size:11px;font-weight:800;margin-right:7px}.normal{color:var(--green)}@media(max-width:760px){.grid{grid-template-columns:1fr}.wide{grid-column:auto}.top{align-items:flex-start;flex-direction:column}}
</style></head><body><main>
<header class="top"><div class="brand"><div class="mark">T</div><div><div class="eyebrow">TLS-GUARD · SEMESTER PROJECT</div><h1>Encrypted Traffic Behaviour Dashboard</h1><div class="sub">Controlled lab monitor · Ubuntu local view</div></div></div><div class="pill">● LOCAL DASHBOARD</div></header>
<div class="grid">
<section class="card"><h2>Lab validation · synthetic traffic</h2><div class="buttons"><button data-test class="btn" onclick="runTest('normal')">Run normal traffic</button><button data-test class="btn" onclick="runTest('periodic')">Run periodic pattern</button><button data-test class="btn" onclick="runTest('both')">Run both</button><button id="soundBtn" class="btn sound" onclick="enableSound()">Enable speaker alarm</button></div><div id="status" class="state">Loading…</div><p class="hint">These buttons start your existing TLS-GUARD demo launcher. The periodic test is harmless, generated lab traffic.</p><div class="warning"><b>Host auto-block: OFF by default.</b> Timing cues are review signals, not malware proof. Enable the separate Ubuntu firewall toggle only for a controlled lab test.</div></section>
<section class="card"><h2>Live monitor · this Ubuntu VM only</h2><div class="buttons"><button class="btn primary" onclick="liveAction('start')">Start live monitor</button><button class="btn" onclick="liveAction('stop')">Stop live monitor</button></div><div id="liveStatus" class="state">Stopped</div><p class="hint">Uses Zeek on ens33 to inspect TLS metadata and connection timing visible to this Ubuntu VM. It does not decrypt payloads or see other LAN devices. Optional host auto-block is separate, Ubuntu-only and OFF by default; it does not configure GNS3. JA4 appears only when the JA4 package is enabled and loaded by Zeek.</p></section>
<section class="card"><h2>What this detector can say</h2><div class="notice">Live mode summarizes TLS flows seen by this Ubuntu VM and can raise a repeated-timing review cue at 6+ same-peer TLS flows, 2–900 second mean interval and CV ≤ 0.15. The offline normal/periodic validator is separate. Neither mode proves malware or verifies fingerprint spoofing.</div><p class="hint">Fingerprint values are shown as context only. “Not recorded” means the corresponding field was absent from the current log.</p></section>
<section class="card wide"><h2>Run a trusted project script</h2><div class="buttons"><select id="scriptSelect" class="btn"><option value="">Loading project scripts…</option></select><input id="scriptArgs" class="btn" placeholder="Optional arguments, e.g. periodic"><button id="scriptRun" class="btn" onclick="runProjectScript()">Run selected script</button></div><p class="hint">Generic runner for reviewed .py/.sh files in ~/tlsguard/scripts. tls_detector.py with normal/periodic runs the offline synthetic lab validation—not live traffic and not a firewall. Arguments are passed without a shell. Do not run malware or unknown scripts.</p></section>
<section class="card wide"><h2>Ubuntu host firewall · optional auto-block</h2><label style="display:flex;gap:10px;align-items:center"><input id="autoBlockToggle" type="checkbox" onchange="setAutoBlock(this.checked)"> Enable auto-block for repeated-timing cues or exact fingerprint-watchlist matches</label><div id="blockList" class="empty" style="margin-top:12px">No blocks in this session.</div><p class="warning"><b>Safety:</b> OFF by default. Blocks only public IPv4 destinations from this Ubuntu VM, for 2 minutes, using nftables. Google/YouTube allowlist and missing-SNI fail-safe apply. Timing cues are not malware verdicts. This is host-based, not GNS3 router blocking.</p></section>
<section class="card wide"><h2>Recent live TLS flows</h2><div id="liveFlows" class="empty">Start the live monitor; observed TLS flows will appear here.</div><p class="hint">Observed metadata only—each row is not a malware verdict.</p></section>
<section class="card wide"><h2>Latest detector results</h2><div id="events" class="empty">No fresh results in this dashboard session. Run lab validation or wait for a live review alert.</div></section>
<section class="card wide"><h2>Demo activity</h2><div id="logs" class="log">The app is ready.</div><div class="footer">For this version the dashboard is bound to 127.0.0.1 and is not exposed to your LAN.</div></section>
</div></main>
<script>
let audioOn=false,ctx=null,lastRevision=0,lastAlertStamp='';
function enableSound(){try{ctx=new (window.AudioContext||window.webkitAudioContext)();ctx.resume();audioOn=true;document.getElementById('soundBtn').textContent='Speaker alarm enabled';beep(660,120)}catch(e){alert('Browser audio is unavailable. Check the Ubuntu/VMware audio output.')}}
function beep(freq,duration){if(!audioOn||!ctx)return;const o=ctx.createOscillator(),g=ctx.createGain();o.type='square';o.frequency.value=freq;g.gain.setValueAtTime(.0001,ctx.currentTime);g.gain.exponentialRampToValueAtTime(.18,ctx.currentTime+.02);g.gain.setTargetAtTime(.0001,ctx.currentTime+duration/1000,Math.max(.02,duration/3000));o.connect(g);g.connect(ctx.destination);o.start();o.stop(ctx.currentTime+duration/1000+.12)}
function alarm(){[0,1,2].forEach(i=>setTimeout(()=>beep(880,240),i*370))}
async function setAutoBlock(enabled){try{const r=await fetch('/api/block/auto',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled})});const j=await r.json();if(!r.ok)alert(j.error||'Could not change auto-block setting.');refresh()}catch(e){alert('Dashboard request failed: '+e)}}
async function removeBlock(ip){try{const r=await fetch('/api/block/remove',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})});const j=await r.json();if(!r.ok||!j.ok)alert(j.error||j.message||'Unblock failed.');refresh()}catch(e){alert('Dashboard request failed: '+e)}}
function renderBlocks(s){const cb=document.getElementById('autoBlockToggle');if(document.activeElement!==cb)cb.checked=!!s.auto_block;const box=document.getElementById('blockList'),items=s.blocks||[];if(!items.length){box.className='empty';box.textContent='No active block entries recorded in this dashboard session.';return}box.className='';box.innerHTML='<div style="overflow:auto"><table style="width:100%;font-size:13px"><tr><th align="left">IP</th><th align="left">SNI</th><th align="left">Reason/status</th><th></th></tr>'+items.slice().reverse().map(x=>`<tr><td>${esc(x.ip)}</td><td>${esc(x.sni)}</td><td>${esc(x.status)} · ${esc(x.reason)}</td><td><button class="btn" onclick="removeBlock('${esc(x.ip)}')">Unblock</button></td></tr>`).join('')+'</table></div>'}
async function liveAction(action){try{const r=await fetch('/api/live/'+action,{method:'POST'});const j=await r.json();if(!r.ok)alert(j.error||'Live monitor action failed.');refresh()}catch(e){alert('Dashboard request failed: '+e)}}
async function loadScripts(){try{const r=await fetch('/api/scripts');const d=await r.json();const sel=document.getElementById('scriptSelect');sel.innerHTML='';if(!d.scripts.length){sel.innerHTML='<option value="">No .py/.sh scripts found</option>';return}for(const name of d.scripts){const o=document.createElement('option');o.value=name;o.textContent=name;sel.appendChild(o)}}catch(e){document.getElementById('scriptSelect').innerHTML='<option>Could not load scripts</option>'}}
async function runProjectScript(){const name=document.getElementById('scriptSelect').value;if(!name){alert('No project script selected.');return}const btn=document.getElementById('scriptRun');btn.disabled=true;try{const r=await fetch('/api/run-script',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,args:document.getElementById('scriptArgs').value})});const j=await r.json();if(!r.ok)alert(j.error||'Could not start script.')}catch(e){alert('Dashboard request failed: '+e)}finally{btn.disabled=false;refresh()}}
async function runTest(which){const b=[...document.querySelectorAll('[data-test]')];b.forEach(x=>x.disabled=true);try{const r=await fetch('/api/run/'+which,{method:'POST'});const j=await r.json();if(!r.ok)alert(j.error||'Could not start test.');}catch(e){alert('Dashboard request failed: '+e)}finally{b.forEach(x=>x.disabled=false);refresh()}}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function renderLiveFlows(flows){const box=document.getElementById('liveFlows');if(!flows.length){box.className='empty';box.textContent='No TLS flows observed in this session yet. Browse HTTPS while the monitor is running.';return}box.className='';box.innerHTML='<div style="overflow:auto"><table style="width:100%;border-collapse:collapse;font-size:12px"><thead><tr><th align="left">Seen</th><th align="left">Source</th><th align="left">Destination</th><th align="left">TLS</th><th align="left">SNI</th><th align="left">JA3/JA4</th></tr></thead><tbody>'+flows.slice().reverse().map(f=>`<tr><td>${esc(f.time)}</td><td>${esc(f.source)}</td><td>${esc(f.destination)}</td><td>${esc(f.tls_version)}</td><td>${esc(f.server_name)}</td><td>${esc(f.ja3)} / ${esc(f.ja4)}</td></tr>`).join('')+'</tbody></table></div>'}
function renderEvents(events){const box=document.getElementById('events');if(!events.length){box.className='empty';box.textContent='No results in this dashboard session yet. Run a labelled lab validation or stop live monitoring to see its session summary.';return}box.className='';box.innerHTML=events.slice().reverse().map(e=>{const watch=e.decision==='FINGERPRINT_WATCHLIST_MATCH';const red=e.decision==='REVIEW_PERIODIC_PATTERN'||watch;const live=e.decision==='OBSERVED_TLS_METADATA';const title=watch?'FINGERPRINT WATCHLIST MATCH · REVIEW':red?'REVIEW CUE · REPEATED TIMING':live?'LIVE OBSERVATION · TLS METADATA':(String(e.scenario||'').startsWith('LAB VALIDATION')?'LAB VALIDATION RESULT':'NO STRONG PERIODIC PATTERN');const fp=(e.fingerprints||[]).map(esc).join('<br>');const style=red?'':live?'border-color:#315b80;background:#142436':'border-color:#2c604d;background:#142a27';return `<article class="alert" style="${style}"><h3>${red?'<span class="badge">REVIEW</span>':''}${title}</h3><p><b>Scenario:</b> ${esc(e.scenario)} &nbsp; <b>Source:</b> ${esc(e.source_ip)} &nbsp; <b>Destination:</b> ${esc(e.destination)}</p><p><b>Reason:</b> ${esc(e.reason)}</p><p><b>Fingerprint context:</b><br>${fp}</p><p class="meta">Matched flows: ${esc(e.matched)} · Unmatched: ${esc(e.unmatched)} · Interval CV: ${esc(e.cv??'not applicable')}</p></article>`}).join('')}
async function refresh(){try{const r=await fetch('/api/state');const s=await r.json();document.getElementById('status').textContent=s.busy?'RUNNING · '+s.status:s.status;document.getElementById('liveStatus').textContent=s.live_status||'Stopped';document.getElementById('logs').textContent=(s.logs||[]).join('\n')||'The app is ready.';document.getElementById('logs').scrollTop=document.getElementById('logs').scrollHeight;renderEvents(s.events||[]);renderBlocks(s);renderLiveFlows(s.live_flows||[]);if(s.revision!==lastRevision){const started=s.started_at?Date.parse(s.started_at):0;const freshAlert=(s.events||[]).some(e=>(e.scenario==='periodic'||String(e.scenario).startsWith('LIVE'))&&e.decision==='REVIEW_PERIODIC_PATTERN'&&Date.parse(e.updated)>=started);const alertEvent=(s.events||[]).find(e=>e.decision==='REVIEW_PERIODIC_PATTERN'&&Date.parse(e.updated)>=started);if(lastRevision!==0&&freshAlert&&alertEvent&&alertEvent.updated!==lastAlertStamp){alarm();lastAlertStamp=alertEvent.updated}lastRevision=s.revision}}catch(e){document.getElementById('status').textContent='Dashboard connection lost.'}}
loadScripts();refresh();setInterval(refresh,1200);
</script></body></html>'''


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        # Avoid noisy access logs; application output is visible in the dashboard.
        return

    def send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if urlparse(self.path).path == "/":
            body = PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif urlparse(self.path).path == "/api/state":
            self.send_json(200, snapshot())
        elif urlparse(self.path).path == "/api/scripts":
            self.send_json(200, {"scripts": list_project_scripts()})
        else:
            self.send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/api/run-script":
            origin = self.headers.get("Origin")
            if origin and origin not in {f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"}:
                self.send_json(403, {"error": "Request origin rejected"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 4096:
                    raise ValueError("Request is too large.")
                payload = json.loads(self.rfile.read(length) or b"{}")
                name = str(payload.get("name", ""))
                args = str(payload.get("args", ""))
                if name not in list_project_scripts():
                    raise ValueError("Choose a script from the project scripts folder.")
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
                return
            with state_lock:
                if state["busy"]:
                    self.send_json(409, {"error": "Another script/test is already running."})
                    return
            threading.Thread(target=run_project_script, args=(name, args), daemon=True).start()
            self.send_json(202, {"status": "script started", "name": name})
            return
        if path in {"/api/block/auto", "/api/block/remove"}:
            origin = self.headers.get("Origin")
            if origin and origin not in {f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"}:
                self.send_json(403, {"error": "Request origin rejected"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length > 2048:
                    raise ValueError("Request is too large.")
                payload = json.loads(self.rfile.read(length) or b"{}")
                if path.endswith("/auto"):
                    with state_lock:
                        state["auto_block"] = bool(payload.get("enabled", False))
                        enabled = state["auto_block"]
                        state["revision"] += 1
                    log_line("Host auto-block " + ("enabled for this session." if enabled else "disabled."))
                    self.send_json(200, {"ok": True, "enabled": enabled})
                else:
                    ip = str(ipaddress.ip_address(str(payload.get("ip", ""))))
                    ok, message = remove_block(ip)
                    self.send_json(200 if ok else 400, {"ok": ok, "message": message})
            except Exception as exc:
                self.send_json(400, {"error": str(exc)})
            return
        if path in {"/api/live/start", "/api/live/stop"}:
            origin = self.headers.get("Origin")
            if origin and origin not in {f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"}:
                self.send_json(403, {"error": "Request origin rejected"})
                return
            if path.endswith("/start"):
                with state_lock:
                    if state["live_active"]:
                        self.send_json(409, {"error": "Live monitor is already running."})
                        return
                threading.Thread(target=start_live_monitor, daemon=True).start()
                self.send_json(202, {"status": "starting live monitor", "interface": LIVE_INTERFACE})
            else:
                stop_live_monitor()
                self.send_json(202, {"status": "stopping live monitor"})
            return
        if path not in {"/api/run/normal", "/api/run/periodic", "/api/run/both"}:
            self.send_json(404, {"error": "Unknown action"})
            return
        origin = self.headers.get("Origin")
        if origin and origin not in {f"http://{HOST}:{PORT}", f"http://localhost:{PORT}"}:
            self.send_json(403, {"error": "Request origin rejected"})
            return
        with state_lock:
            if state["busy"]:
                self.send_json(409, {"error": "A test is already running."})
                return
        choice = path.rsplit("/", 1)[-1]
        threading.Thread(target=run_demo, args=(choice,), daemon=True).start()
        self.send_json(202, {"status": "started", "scenario": choice})


def main() -> None:
    if not BASE.is_dir():
        raise SystemExit(f"Project folder not found: {BASE}\nRun this app as the Ubuntu project user, not with sudo.")
    if not LAUNCHER.is_file():
        raise SystemExit(f"Existing demo launcher not found: {LAUNCHER}")
    for tool in ("python3", "bash"):
        if not shutil.which(tool):
            raise SystemExit(f"Required program not found: {tool}")
    print("Live capture runs as this user using Zeek CAP_NET_RAW permission.")
    print("Run the one-time capture-permission helper if live capture reports permission denied.")
    print("TLS-GUARD local dashboard")
    print(f"Project: {BASE}")
    print(f"Open http://{HOST}:{PORT} in the Ubuntu VM browser.")
    print("Keep this terminal open while using the dashboard. Stop it with Ctrl+C.")
    print("Optional auto-block is Ubuntu-host nftables only, OFF by default, and not GNS3 firewall enforcement.")
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard.")
    finally:
        stop_live_monitor()
        server.server_close()


if __name__ == "__main__":
    main()

