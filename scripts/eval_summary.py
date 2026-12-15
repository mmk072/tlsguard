import csv
import json
from pathlib import Path

root = Path.home() / "tlsguard" / "results" / "runs"
scenarios = ("normal", "periodic")
rows = []
counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0, "incomplete": 0}

if not root.exists():
    raise SystemExit(f"Run folder not found: {root}")

for run_dir in sorted((p for p in root.iterdir() if p.is_dir()), key=lambda p: p.name):
    for scenario in scenarios:
        path = run_dir / scenario / f"{scenario}_alerts.json"
        if not path.exists():
            continue
        data = json.loads(path.read_text(encoding="utf-8"))
        matched = data.get("matched_conn_flows", 0)
        ssl_matched = data.get("matched_ssl_flows", 0)
        unmatched = data.get("unmatched_endpoint_requests", 0)
        requests = data.get("endpoint_requests", 0)
        decision = data.get("decision", "unknown")
        complete = requests == 8 and matched == 8 and ssl_matched == 8 and unmatched == 0
        expected_review = scenario == "periodic"
        predicted_review = decision == "REVIEW_PERIODIC_PATTERN"
        if not complete or decision not in ("REVIEW_PERIODIC_PATTERN", "NO_STRONG_PERIODIC_PATTERN"):
            outcome = "INCOMPLETE"
            counts["incomplete"] += 1
        elif expected_review and predicted_review:
            outcome = "TP"
            counts["TP"] += 1
        elif expected_review and not predicted_review:
            outcome = "FN"
            counts["FN"] += 1
        elif not expected_review and predicted_review:
            outcome = "FP"
            counts["FP"] += 1
        else:
            outcome = "TN"
            counts["TN"] += 1
        rows.append({
            "run_id": run_dir.name,
            "scenario": scenario,
            "requests": requests,
            "matched_conn": matched,
            "matched_ssl": ssl_matched,
            "unmatched": unmatched,
            "cv": data.get("coefficient_of_variation"),
            "decision": decision,
            "outcome": outcome
        })

if not rows:
    raise SystemExit("No detector JSON files were found under the runs folder")

print("RUN_ID SCENARIO REQUESTS CONN_MATCH SSL_MATCH UNMATCHED CV DECISION OUTCOME")
for row in rows:
    print(
        row["run_id"], row["scenario"], row["requests"], row["matched_conn"],
        row["matched_ssl"], row["unmatched"], row["cv"], row["decision"], row["outcome"]
    )

positive_total = counts["TP"] + counts["FN"]
negative_total = counts["FP"] + counts["TN"]
detection_rate = counts["TP"] / positive_total if positive_total else None
false_positive_rate = counts["FP"] / negative_total if negative_total else None

print("\nSYNTHETIC PERIODIC-PATTERN SUMMARY")
print(json.dumps(counts, indent=2))
print("Periodic-pattern detection rate:", f"{detection_rate:.3f}" if detection_rate is not None else "not available")
print("Normal-pattern false-positive rate:", f"{false_positive_rate:.3f}" if false_positive_rate is not None else "not available")
print("These figures evaluate only the labelled synthetic periodic/non-periodic examples; they are not malware-detection rates.")

output = root.parent / "evaluation_summary.csv"
with output.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
print("Saved detailed rows to", output)

