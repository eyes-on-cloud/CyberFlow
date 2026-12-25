
"""Run behavioural TCP port-scan detection on a PCAP file."""

from __future__ import annotations
from collections import Counter
import argparse
import csv
from pathlib import Path

from packet_engine.behavioral_detector import (
    BehavioralPortScanDetector,
    DetectorConfig,
)
from packet_engine.tshark_extractor import TSharkExtractor


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Detect scan-like TCP behaviour in a PCAP file."
    )
    parser.add_argument("pcap_file", help="Path to the PCAP/PCAPNG file")
    parser.add_argument(
        "--output",
        default="exports/port_scan_results.csv",
        help="Output CSV path",
    )
    parser.add_argument(
        "--window",
        type=float,
        default=1.0,
        help="Analysis window in seconds (default: 1.0)",
    )

    args = parser.parse_args()

    pcap_path = Path(args.pcap_file)
    output_path = Path(args.output)

    if not pcap_path.is_file():
        parser.error(f"PCAP file not found: {pcap_path}")

    if args.window <= 0:
        parser.error("--window must be greater than zero")

    print(f"\nReading PCAP: {pcap_path}")

    extractor = TSharkExtractor()
    packets = extractor.extract(pcap_path)

    print(f"Extracted packets: {len(packets)}")

    config = DetectorConfig(window_seconds=args.window)
    detector = BehavioralPortScanDetector(config)
    assessments = detector.analyze(packets)

    suspicious_windows = [
        result for result in assessments if result.suspicious
    ]

    output_path.parent.mkdir(parents=True, exist_ok=True)

    fieldnames = list(assessments[0].to_dict().keys()) if assessments else [
        "source_ip",
        "window_start",
        "window_seconds",
        "tcp_packets",
        "syn_packets",
        "syn_rate",
        "rst_packets",
        "unique_destination_ports",
        "unique_destination_ips",
        "repeated_attempts",
        "suspicious",
        "reasons",
    ]

    with output_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()

        for assessment in assessments:
            writer.writerow(assessment.to_dict())
    print("\n========== PORT SCAN ANALYSIS ==========")
    print(f"Analysis windows: {len(assessments)}")
    print(f"Suspicious windows: {len(suspicious_windows)}")
    print(f"Normal windows: {len(assessments) - len(suspicious_windows)}")

    print("\nScan Classification Summary:")

    classification_counts = Counter(
        (result.scan_type, result.suspicious)
        for result in assessments
    )

    for (scan_type, suspicious), count in sorted(classification_counts.items()):
        status = "Suspicious" if suspicious else "Not suspicious"
        print(f"{scan_type}: {count} windows ({status})")
        
    
    if suspicious_windows:
        print("\nSuspicious activity:")
        for result in suspicious_windows:
            print(
                f"\nSource IP: {result.source_ip}"
                f"\nScan Type: {result.scan_type}"
                f"\nWindow start: {result.window_start:.2f}s"
                f"\nInitial SYN packets: {result.syn_packets}"
                f"\nUnique destination ports: "
                f"{result.unique_destination_ports}"
                f"\nSYN rate: {result.syn_rate:.2f} packets/sec"
                f"\nRepeated attempts: {result.repeated_attempts}"
                f"\nReasons: {', '.join(result.reasons)}"
            )
    else:
        print("\nNo suspicious scan-like windows detected.")

    print(f"\nCSV report saved to: {output_path.resolve()}")


if __name__ == "__main__":
    main()
