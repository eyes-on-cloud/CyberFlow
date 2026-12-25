
"""Typed records used by the packet and flow pipeline."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from math import sqrt
from typing import Any


@dataclass(slots=True)
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol: str
    length: int
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int | None = None
    dns_query: str | None = None
    tls_server_name: str | None = None

    def __post_init__(self) -> None:
        if self.timestamp < 0:
            raise ValueError("timestamp must be non-negative")
        if not self.src_ip or not self.dst_ip:
            raise ValueError("source and destination IP addresses are required")
        if self.length < 0:
            raise ValueError("packet length must be non-negative")
        if not self.protocol:
            self.protocol = "UNKNOWN"
        for name in ("src_port", "dst_port"):
            value = getattr(self, name)
            if value is not None and not 0 <= value <= 65535:
                raise ValueError(f"{name} must be between 0 and 65535")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FlowRecord:
    flow_id: str
    first_seen: float
    last_seen: float
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int | None
    dst_port: int | None

    packet_count: int = 0
    byte_count: int = 0

    forward_packets: int = 0
    reverse_packets: int = 0
    forward_bytes: int = 0
    reverse_bytes: int = 0

    tcp_flags_or: int = 0
    tcp_syn_count: int = 0
    tcp_ack_count: int = 0
    tcp_fin_count: int = 0
    tcp_rst_count: int = 0

    inter_arrival_count: int = 0
    inter_arrival_sum: float = 0.0
    inter_arrival_sum_sq: float = 0.0
    inter_arrival_min: float | None = None
    inter_arrival_max: float | None = None

    dns_queries: list[str] = field(default_factory=list)
    tls_server_names: list[str] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def packets_per_second(self) -> float:
        return self.packet_count / self.duration if self.duration > 0 else float(self.packet_count)

    @property
    def bytes_per_second(self) -> float:
        return self.byte_count / self.duration if self.duration > 0 else float(self.byte_count)

    @property
    def average_packet_size(self) -> float:
        return self.byte_count / self.packet_count if self.packet_count else 0.0

    @property
    def forward_packets_per_second(self) -> float:
        return self.forward_packets / self.duration if self.duration > 0 else float(self.forward_packets)

    @property
    def reverse_packets_per_second(self) -> float:
        return self.reverse_packets / self.duration if self.duration > 0 else float(self.reverse_packets)

    @property
    def forward_bytes_per_second(self) -> float:
        return self.forward_bytes / self.duration if self.duration > 0 else float(self.forward_bytes)

    @property
    def reverse_bytes_per_second(self) -> float:
        return self.reverse_bytes / self.duration if self.duration > 0 else float(self.reverse_bytes)

    @property
    def min_inter_arrival_time(self) -> float:
        return self.inter_arrival_min if self.inter_arrival_min is not None else 0.0

    @property
    def max_inter_arrival_time(self) -> float:
        return self.inter_arrival_max if self.inter_arrival_max is not None else 0.0

    @property
    def mean_inter_arrival_time(self) -> float:
        if not self.inter_arrival_count:
            return 0.0
        return self.inter_arrival_sum / self.inter_arrival_count
    @property
    def std_inter_arrival_time(self) -> float:
        if not self.inter_arrival_count:
            return 0.0
        mean = self.mean_inter_arrival_time
        variance = (
            self.inter_arrival_sum_sq / self.inter_arrival_count
            - mean * mean
        )
        return sqrt(max(0.0, variance))

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result.update({
            "duration": self.duration,
            "packets_per_second": self.packets_per_second,
            "bytes_per_second": self.bytes_per_second,
            "average_packet_size": self.average_packet_size,
            "forward_packets_per_second": self.forward_packets_per_second,
            "reverse_packets_per_second": self.reverse_packets_per_second,
            "forward_bytes_per_second": self.forward_bytes_per_second,
            "reverse_bytes_per_second": self.reverse_bytes_per_second,
            "mean_inter_arrival_time": self.mean_inter_arrival_time,
            "std_inter_arrival_time": self.std_inter_arrival_time,
            "inter_arrival_min": self.min_inter_arrival_time,
            "inter_arrival_max": self.max_inter_arrival_time,
        })
        return result