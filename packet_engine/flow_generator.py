
"""Bidirectional 5-tuple flow generation with an idle timeout."""
from __future__ import annotations

from collections import OrderedDict
import hashlib
from typing import Iterable

from .models import FlowRecord, PacketRecord


class FlowGenerator:
    """Aggregate packets into bidirectional flows."""

    def __init__(self, idle_timeout_seconds: float = 60.0) -> None:
        if idle_timeout_seconds <= 0:
            raise ValueError("idle_timeout_seconds must be positive")

        self.idle_timeout_seconds = float(idle_timeout_seconds)
        self._active: OrderedDict[tuple, FlowRecord] = OrderedDict()
        self._completed: list[FlowRecord] = []

    @staticmethod
    def _key(packet: PacketRecord) -> tuple:
        left = (packet.src_ip, packet.src_port or 0)
        right = (packet.dst_ip, packet.dst_port or 0)
        endpoints = tuple(sorted((left, right)))
        return packet.protocol.upper(), endpoints

    @staticmethod
    def _flow_id(key: tuple, first_seen: float) -> str:
        raw = repr((key, first_seen)).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:20]

    def add(self, packet: PacketRecord) -> None:
        key = self._key(packet)
        flow = self._active.get(key)

        if (
            flow is not None
            and packet.timestamp - flow.last_seen > self.idle_timeout_seconds
        ):
            self._completed.append(flow)
            del self._active[key]
            flow = None

        if flow is None:
            flow = FlowRecord(
                flow_id=self._flow_id(key, packet.timestamp),
                first_seen=packet.timestamp,
                last_seen=packet.timestamp,
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                protocol=packet.protocol.upper(),
                src_port=packet.src_port,
                dst_port=packet.dst_port,
            )
            self._active[key] = flow

        # Inter-arrival time: gap between consecutive packets in this flow.
        previous_timestamp = flow.last_seen
        if packet.timestamp >= previous_timestamp and flow.packet_count > 0:
            gap = packet.timestamp - previous_timestamp
            flow.inter_arrival_count += 1
            flow.inter_arrival_sum += gap
            flow.inter_arrival_sum_sq += gap * gap

            if flow.inter_arrival_min is None or gap < flow.inter_arrival_min:
                flow.inter_arrival_min = gap

            if flow.inter_arrival_max is None or gap > flow.inter_arrival_max:
                flow.inter_arrival_max = gap

        flow.last_seen = max(flow.last_seen, packet.timestamp)

        flow.packet_count += 1
        flow.byte_count += packet.length

        # Preserve the first packet's direction as forward.
        forward = (
            packet.src_ip == flow.src_ip
            and packet.dst_ip == flow.dst_ip
            and packet.src_port == flow.src_port
            and packet.dst_port == flow.dst_port
        )

        if forward:
            flow.forward_packets += 1
            flow.forward_bytes += packet.length
        else:
            flow.reverse_packets += 1
            flow.reverse_bytes += packet.length

        # TCP flag counts.
        if packet.tcp_flags is not None:
            flags = packet.tcp_flags
            flow.tcp_flags_or |= flags

            if flags & 0x02:
                flow.tcp_syn_count += 1
            if flags & 0x10:
                flow.tcp_ack_count += 1
            if flags & 0x01:
                flow.tcp_fin_count += 1
            if flags & 0x04:
                flow.tcp_rst_count += 1

        if packet.dns_query and packet.dns_query not in flow.dns_queries:
            flow.dns_queries.append(packet.dns_query)

        if (
            packet.tls_server_name
            and packet.tls_server_name not in flow.tls_server_names
        ):
            flow.tls_server_names.append(packet.tls_server_name)

    def consume(
        self,
        packets: Iterable[PacketRecord],
        flush: bool = True,
    ) -> list[FlowRecord]:
        """Consume packets in timestamp order; optionally flush remaining flows."""
        result: list[FlowRecord] = []

        for packet in packets:
            self.add(packet)

            if self._completed:
                result.extend(self._completed)
                self._completed.clear()

        if flush:
            result.extend(self.flush())

        return result

    def flush(self) -> list[FlowRecord]:
        result = list(self._completed) + list(self._active.values())
        self._completed.clear()
        self._active.clear()

        return sorted(
            result,
            key=lambda flow: (flow.first_seen, flow.flow_id),
        )
