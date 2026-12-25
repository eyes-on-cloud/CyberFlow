
"""Generate a consolidated threat summary for each source IP."""

from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
EXPORTS = ROOT / "exports"

ANOMALY_FILE = EXPORTS / "anomaly_results.csv"
SCAN_FILE = EXPORTS / "port_scan_results.csv"

SUMMARY_CSV = EXPORTS / "source_ip_threat_summary.csv"
SUMMARY_JSON = EXPORTS / "source_ip_threat_summary.json"


def read_csv(path: Path) -> list[dict]:
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    with path.open("r", newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def overlaps(start_a, end_a, start_b, end_b):
    return start_a <= end_b and end_a >= start_b


def main():
    flows = read_csv(ANOMALY_FILE)
    windows = read_csv(SCAN_FILE)

    summaries = defaultdict(lambda: {
        "total_flows": 0,
        "anomalous_flows": 0,
        "suspicious_scan_windows": 0,
        "scan_types": Counter(),
        "correlated_flow_ids": set(),
        "max_syn_rate": 0.0,
        "max_unique_destination_ports": 0,
        "lowest_anomaly_score": None,
    })

    # Summarise flow-level results.
    for flow in flows:
        ip = flow["src_ip"]
        item = summaries[ip]

        item["total_flows"] += 1

        if flow["status"].strip().lower() == "anomaly":
            item["anomalous_flows"] += 1

            score = float(flow["anomaly_score"])
            current = item["lowest_anomaly_score"]

            if current is None or score < current:
                item["lowest_anomaly_score"] = score

    # Summarise scan windows and correlate unique anomalous flows.
    for window in windows:
        ip = window["source_ip"]
        item = summaries[ip]

        scan_type = window["scan_type"]
        item["scan_types"][scan_type] += 1

        if window["suspicious"].strip().lower() != "true":
            continue

        item["suspicious_scan_windows"] += 1

        syn_rate = float(window["syn_rate"])
        unique_ports = int(window["unique_destination_ports"])

        item["max_syn_rate"] = max(
            item["max_syn_rate"], syn_rate
        )
        item["max_unique_destination_ports"] = max(
            item["max_unique_destination_ports"], unique_ports
        )

        window_start = float(window["window_start"])
        window_end = (
            window_start + float(window["window_seconds"])
        )

        for flow in flows:
            if flow["src_ip"] != ip:
                continue

            if flow["status"].strip().lower() != "anomaly":
                continue

            flow_start = float(flow["first_seen"])
            flow_end = float(flow["last_seen"])

            if overlaps(
                flow_start, flow_end, window_start, window_end
            ):
                item["correlated_flow_ids"].add(flow["flow_id"])

    # Build exportable records.
    records = []

    for ip, item in sorted(summaries.items()):
        correlated_count = len(item["correlated_flow_ids"])

        if item["suspicious_scan_windows"] and item["anomalous_flows"]:
            assessment = "Multiple detection signals"
        elif item["suspicious_scan_windows"]:
            assessment = "Behavioural scan detection"
        elif item["anomalous_flows"]:
            assessment = "Flow anomalies detected"
        else:
            assessment = "No detected suspicious activity"

        records.append({
            "source_ip": ip,
            "total_flows": item["total_flows"],
            "anomalous_flows": item["anomalous_flows"],
            "suspicious_scan_windows": item["suspicious_scan_windows"],
            "scan_types": json.dumps(dict(item["scan_types"])),
            "correlated_anomalous_flows": correlated_count,
            "max_syn_rate": round(item["max_syn_rate"], 2),
            "max_unique_destination_ports": (
                item["max_unique_destination_ports"]
            ),
            "lowest_anomaly_score": item["lowest_anomaly_score"],
            "assessment": assessment,
        })

    EXPORTS.mkdir(parents=True, exist_ok=True)

    if records:
        with SUMMARY_CSV.open(
            "w", newline="", encoding="utf-8"
        ) as file:
            writer = csv.DictWriter(
                file, fieldnames=list(records[0].keys())
            )
            writer.writeheader()
            writer.writerows(records)

    with SUMMARY_JSON.open("w", encoding="utf-8") as file:
        json.dump(records, file, indent=4)

    print("\n========== SOURCE IP THREAT SUMMARY ==========")

    for record in records:
        print(f"\nSource IP: {record['source_ip']}")
        print(f"Total flows: {record['total_flows']}")
        print(f"Anomalous flows: {record['anomalous_flows']}")
        print(
            f"Suspicious scan windows: "
            f"{record['suspicious_scan_windows']}"
        )
        print(
            f"Correlated anomalous flows: "
            f"{record['correlated_anomalous_flows']}"
        )
        print(f"Scan types: {record['scan_types']}")
        print(f"Maximum SYN rate: {record['max_syn_rate']}")
        print(
            "Maximum unique destination ports: "
            f"{record['max_unique_destination_ports']}"
        )
        print(f"Assessment: {record['assessment']}")

    print(f"\nCSV saved to: {SUMMARY_CSV.resolve()}")
    print(f"JSON saved to: {SUMMARY_JSON.resolve()}")


if __name__ == "__main__":
    main()
