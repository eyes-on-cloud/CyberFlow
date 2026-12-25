
"""Behaviour-based TCP port scan detection using packet time windows."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from math import floor
from typing import Iterable

from .models import PacketRecord


@dataclass(frozen=True, slots=True)
class DetectorConfig:
    """Configurable thresholds for identifying scan-like behaviour."""

    window_seconds: float = 1.0
    min_unique_ports: int = 20
    min_unique_ips: int = 10
    min_syn_packets: int = 20
    min_syn_rate: float = 10.0
    min_repeated_attempts: int = 20

    def __post_init__(self) -> None:
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if self.min_unique_ports < 1:
            raise ValueError("min_unique_ports must be at least 1")
        if self.min_unique_ips < 1:
            raise ValueError("min_unique_ips must be at least 1")
        if self.min_syn_packets < 1:
            raise ValueError("min_syn_packets must be at least 1")
        if self.min_syn_rate < 0:
            raise ValueError("min_syn_rate cannot be negative")
        if self.min_repeated_attempts < 1:
            raise ValueError("min_repeated_attempts must be at least 1")


@dataclass(slots=True)
class WindowAssessment:
    """Behavioural statistics for one source IP in one time window."""

    source_ip: str
    window_start: float
    window_seconds: float
    tcp_packets: int
    syn_packets: int
    syn_rate: float
    rst_packets: int
    unique_destination_ports: int
    unique_destination_ips: int
    repeated_attempts: int
    scan_type: str
    suspicious: bool
    reasons: list[str]

    def to_dict(self) -> dict:
        return {
            "source_ip": self.source_ip,
            "window_start": self.window_start,
            "window_seconds": self.window_seconds,
            "tcp_packets": self.tcp_packets,
            "syn_packets": self.syn_packets,
            "syn_rate": self.syn_rate,
            "rst_packets": self.rst_packets,
            "unique_destination_ports": self.unique_destination_ports,
            "unique_destination_ips": self.unique_destination_ips,
            "repeated_attempts": self.repeated_attempts,
            "scan_type": self.scan_type,
            "suspicious": self.suspicious,
            "reasons": "; ".join(self.reasons),
        }


class BehavioralPortScanDetector:
    """Detect and classify scan-like TCP behaviour in fixed time windows."""

    def __init__(self, config: DetectorConfig | None = None) -> None:
        self.config = config or DetectorConfig()

    def analyze(
        self, packets: Iterable[PacketRecord]
    ) -> list[WindowAssessment]:

        groups: dict[tuple[float, str], dict] = defaultdict(
            lambda: {
                "tcp_packets": 0,
                "syn_packets": 0,
                "rst_packets": 0,
                "syn_destination_ports": set(),
                "syn_destination_ips": set(),
                "syn_destination_endpoints": set(),
            }
        )

        window_size = self.config.window_seconds

        for packet in packets:
            if packet.protocol.upper() != "TCP":
                continue

            if packet.src_port is None or packet.dst_port is None:
                continue

            if packet.tcp_flags is None:
                continue

            window_start = (
                floor(packet.timestamp / window_size) * window_size
            )
            key = (window_start, packet.src_ip)
            stats = groups[key]

            stats["tcp_packets"] += 1
            flags = packet.tcp_flags

            if flags & 0x04:
                stats["rst_packets"] += 1

            # Initial SYN: SYN bit set, ACK bit unset.
            if flags & 0x02 and not flags & 0x10:
                stats["syn_packets"] += 1
                stats["syn_destination_ports"].add(packet.dst_port)
                stats["syn_destination_ips"].add(packet.dst_ip)
                stats["syn_destination_endpoints"].add(
                    (packet.dst_ip, packet.dst_port)
                )

        results: list[WindowAssessment] = []

        for (window_start, source_ip), stats in sorted(groups.items()):
            syn_count = stats["syn_packets"]
            unique_ports = len(stats["syn_destination_ports"])
            unique_ips = len(stats["syn_destination_ips"])
            unique_endpoints = len(stats["syn_destination_endpoints"])

            syn_rate = syn_count / window_size
            repeated_attempts = max(0, syn_count - unique_endpoints)

            # Determine the pattern of destination diversity.
            vertical = (
                unique_ports >= max(2, self.config.min_unique_ports)
            )

            horizontal = (
                unique_ips >= max(2, self.config.min_unique_ips)
            )           
            
            if vertical and horizontal:
                scan_type = "mixed_scan"
            elif vertical:
                scan_type = "vertical_port_scan"
            elif horizontal:
                scan_type = "horizontal_port_scan"
            elif (
                repeated_attempts >= self.config.min_repeated_attempts
            ):
                scan_type = "repeated_connection_attempts"
            else:
                scan_type = "normal"

            enough_syn_packets = (
                syn_count >= self.config.min_syn_packets
            )
            high_syn_rate = syn_rate >= self.config.min_syn_rate

            suspicious = (
                (vertical or horizontal)
                and enough_syn_packets
                and high_syn_rate
            )

            reasons: list[str] = []

            if vertical:
                reasons.append(
                    f"{unique_ports} unique destination ports"
                )

            if horizontal:
                reasons.append(
                    f"{unique_ips} unique destination IPs"
                )

            if enough_syn_packets:
                reasons.append(f"{syn_count} initial SYN requests")

            if high_syn_rate:
                reasons.append(
                    f"SYN rate of {syn_rate:.2f} packets/second"
                )

            if repeated_attempts:
                reasons.append(
                    f"{repeated_attempts} repeated SYN attempts"
                )

            results.append(
                WindowAssessment(
                    source_ip=source_ip,
                    window_start=window_start,
                    window_seconds=window_size,
                    tcp_packets=stats["tcp_packets"],
                    syn_packets=syn_count,
                    syn_rate=syn_rate,
                    rst_packets=stats["rst_packets"],
                    unique_destination_ports=unique_ports,
                    unique_destination_ips=unique_ips,
                    repeated_attempts=repeated_attempts,
                    scan_type=scan_type,
                    suspicious=suspicious,
                    reasons=reasons if suspicious else (
                        reasons if scan_type == "repeated_connection_attempts"
                        else []
                    ),
                )
            )

        return results
