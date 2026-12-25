
"""Combine Isolation Forest and behavioural scan detection results."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_ANOMALY_FILE = PROJECT_ROOT / "exports" / "anomaly_results.csv"
DEFAULT_SCAN_FILE = PROJECT_ROOT / "exports" / "port_scan_results.csv"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "exports"


def read_csv(path: Path) -> list[dict]:
    if not path.is_file():
        raise FileNotFoundError(f"Input file not found: {path}")

    with path.open("r", newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def to_float(value: str, field: str) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        raise ValueError(f"Invalid numeric value for {field}: {value!r}")


def to_bool(value: str) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes"}


def overlaps(
    flow_start: float,
    flow_end: float,
    window_start: float,
    window_end: float,
) -> bool:
    return flow_start <= window_end and flow_end >= window_start


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Combine flow anomalies and behavioural scan detections."
    )
    parser.add_argument(
        "--anomalies",
        type=Path,
        default=DEFAULT_ANOMALY_FILE,
    )
    parser.add_argument(
        "--scans",
        type=Path,
        default=DEFAULT_SCAN_FILE,
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
    )

    args = parser.parse_args()

    anomalies = read_csv(args.anomalies)
    scan_windows = read_csv(args.scans)

    required_anomaly_fields = {
        "src_ip", "first_seen", "last_seen",
        "anomaly_score", "status",
    }
    required_scan_fields = {
        "source_ip", "window_start", "window_seconds",
        "scan_type", "suspicious",
    }

    if anomalies and not required_anomaly_fields.issubset(anomalies[0]):
        raise ValueError("Anomaly CSV is missing required columns.")

    if scan_windows and not required_scan_fields.issubset(scan_windows[0]):
        raise ValueError("Port-scan CSV is missing required columns.")

    anomalous_flows = [
        flow for flow in anomalies
        if flow["status"].strip().lower() == "anomaly"
    ]

    suspicious_windows = [
        window for window in scan_windows
        if to_bool(window["suspicious"])
    ]

    events = []
    correlated_flow_ids = set()

    # Correlate anomalous flows with suspicious behavioural windows.
    for window in suspicious_windows:
        source_ip = window["source_ip"]
        window_start = to_float(window["window_start"], "window_start")
        window_seconds = to_float(
            window["window_seconds"], "window_seconds"
        )
        window_end = window_start + window_seconds

        matching_flows = []

        for flow in anomalous_flows:
            if flow["src_ip"] != source_ip:
                continue

            flow_start = to_float(flow["first_seen"], "first_seen")
            flow_end = to_float(flow["last_seen"], "last_seen")

            if overlaps(
                flow_start, flow_end, window_start, window_end
            ):
                matching_flows.append(flow)
                correlated_flow_ids.add(flow["flow_id"])

        scores = [
            to_float(flow["anomaly_score"], "anomaly_score")
            for flow in matching_flows
        ]

        events.append({
            "event_type": (
                "combined_evidence" if matching_flows
                else "behavioural_scan_only"
            ),
            "source_ip": source_ip,
            "window_start": window_start,
            "window_seconds": window_seconds,
            "scan_type": window["scan_type"],
            "suspicious": True,
            "syn_packets": int(window["syn_packets"]),
            "syn_rate": to_float(window["syn_rate"], "syn_rate"),
            "unique_destination_ports": int(
                window["unique_destination_ports"]
            ),
            "unique_destination_ips": int(
                window["unique_destination_ips"]
            ),
            "repeated_attempts": int(window["repeated_attempts"]),
            "anomalous_flow_count": len(matching_flows),
            "lowest_anomaly_score": min(scores) if scores else None,
            "evidence": (
                "Suspicious scan behaviour and overlapping anomalous flows"
                if matching_flows
                else "Suspicious behavioural scan detection"
            ),
        })

    # Retain anomalous flows that did not overlap a suspicious scan window.
    for flow in anomalous_flows:
        if flow["flow_id"] in correlated_flow_ids:
            continue

        events.append({
            "event_type": "flow_anomaly_only",
            "source_ip": flow["src_ip"],
            "window_start": to_float(flow["first_seen"], "first_seen"),
            "window_seconds": (
                to_float(flow["last_seen"], "last_seen")
                - to_float(flow["first_seen"], "first_seen")
            ),
            "scan_type": "not_detected",
            "suspicious": False,
            "syn_packets": 0,
            "syn_rate": 0.0,
            "unique_destination_ports": 0,
            "unique_destination_ips": 0,
            "repeated_attempts": 0,
            "anomalous_flow_count": 1,
            "lowest_anomaly_score": to_float(
                flow["anomaly_score"], "anomaly_score"
            ),
            "evidence": "Isolation Forest flow anomaly without an "
                        "overlapping suspicious scan window",
        })

    args.output_dir.mkdir(parents=True, exist_ok=True)

    events_file = args.output_dir / "unified_events.csv"
    summary_file = args.output_dir / "unified_summary.json"

    fieldnames = [
        "event_type",
        "source_ip",
        "window_start",
        "window_seconds",
        "scan_type",
        "suspicious",
        "syn_packets",
        "syn_rate",
        "unique_destination_ports",
        "unique_destination_ips",
        "repeated_attempts",
        "anomalous_flow_count",
        "lowest_anomaly_score",
        "evidence",
    ]

    with events_file.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(events)

    event_counts = Counter(event["event_type"] for event in events)
    scan_counts = Counter(
        window["scan_type"] for window in scan_windows
    )

    summary = {
        "input_files": {
            "anomaly_results": str(args.anomalies),
            "port_scan_results": str(args.scans),
        },
        "total_flows": len(anomalies),
        "anomalous_flows": len(anomalous_flows),
        "normal_flows": len(anomalies) - len(anomalous_flows),
        "total_scan_windows": len(scan_windows),
        "suspicious_scan_windows": len(suspicious_windows),
        "non_suspicious_scan_windows": (
            len(scan_windows) - len(suspicious_windows)
        ),
        "scan_classifications": dict(scan_counts),
        "correlated_anomalous_flows": len(correlated_flow_ids),
        "unified_event_counts": dict(event_counts),
        "total_unified_events": len(events),
        "interpretation": (
            "These results identify statistical anomalies and suspicious "
            "behavioural patterns. They do not independently establish "
            "malicious intent or confirm an attack."
        ),
    }

    with summary_file.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print("\n========== UNIFIED THREAT ANALYSIS ==========")
    print(f"Total flows: {summary['total_flows']}")
    print(f"Anomalous flows: {summary['anomalous_flows']}")
    print(f"Normal flows: {summary['normal_flows']}")
    print(f"Total scan windows: {summary['total_scan_windows']}")
    print(f"Suspicious scan windows: {summary['suspicious_scan_windows']}")
    print(f"Correlated anomalous flows: {summary['correlated_anomalous_flows']}")

    print("\nUnified event summary:")
    for event_type, count in sorted(event_counts.items()):
        print(f"{event_type}: {count}")

    print(f"\nCSV report saved to: {events_file.resolve()}")
    print(f"JSON summary saved to: {summary_file.resolve()}")


if __name__ == "__main__":
    main()
