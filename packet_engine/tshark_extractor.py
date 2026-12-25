
"""Safe TShark JSON extraction for offline PCAP/PCAPNG files.

Supports Elasticsearch-style wrapped records and nested TShark layers.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .models import PacketRecord


class TSharkError(RuntimeError):
    """Raised when TShark cannot be located or extraction fails."""


def _values_for_key(value: Any, wanted: set[str]) -> Iterator[Any]:
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = str(key).lower()
            if normalized in wanted or any(
                normalized.endswith("_" + name) for name in wanted
            ):
                if isinstance(child, list):
                    yield from child
                else:
                    yield child
            else:
                yield from _values_for_key(child, wanted)
    elif isinstance(value, list):
        for child in value:
            yield from _values_for_key(child, wanted)


def _get(layers: dict[str, Any], *names: str) -> Any:
    wanted: set[str] = set()
    for name in names:
        normalized = name.lower()
        wanted.add(normalized)
        wanted.add(normalized.replace(".", "_"))

    for value in _values_for_key(layers, wanted):
        if value not in (None, "", []):
            return value
    return None


def _has_layer(layers: dict[str, Any], *names: str) -> bool:
    return any(name in layers for name in names)


def _as_int(value: Any) -> int | None:
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return None

    try:
        return int(str(value), 0)
    except ValueError:
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return None


def _as_timestamp(value: Any) -> float | None:
    """Convert Unix or ISO-8601 timestamps to Unix seconds."""
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return None

    text = str(value).strip()

    try:
        return float(text)
    except ValueError:
        pass

    try:
        normalized = text.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError:
        return None


def packet_from_tshark_json(item: dict[str, Any]) -> PacketRecord | None:
    """Convert one TShark JSON packet into a normalized packet."""
    try:
        source = item.get("_source", item)
        layers = source.get("layers", {})

        if not isinstance(layers, dict):
            return None

        timestamp = _as_timestamp(_get(layers, "frame.time_epoch"))
        src_ip = _get(layers, "ip.src", "ipv6.src")
        dst_ip = _get(layers, "ip.dst", "ipv6.dst")

        if timestamp is None or not src_ip or not dst_ip:
            return None

        if _has_layer(layers, "tcp"):
            protocol = "TCP"
        elif _has_layer(layers, "udp"):
            protocol = "UDP"
        elif _has_layer(layers, "icmp", "icmpv6"):
            protocol = "ICMP"
        else:
            protocol = str(
                _get(layers, "_ws.col.Protocol", "ip.proto", "ipv6.nxt")
                or "UNKNOWN"
            ).upper()

        dns_query = _get(layers, "dns.qry.name")
        tls_name = _get(layers, "tls.handshake.extensions_server_name")

        return PacketRecord(
            timestamp=timestamp,
            src_ip=str(src_ip),
            dst_ip=str(dst_ip),
            protocol=protocol,
            length=_as_int(_get(layers, "frame.len")) or 0,
            src_port=_as_int(_get(layers, "tcp.srcport", "udp.srcport")),
            dst_port=_as_int(_get(layers, "tcp.dstport", "udp.dstport")),
            tcp_flags=_as_int(_get(layers, "tcp.flags")),
            dns_query=str(dns_query) if dns_query else None,
            tls_server_name=str(tls_name) if tls_name else None,
        )

    except (KeyError, TypeError, ValueError):
        return None


class TSharkExtractor:
    def __init__(
        self, executable: str | None = None, timeout_seconds: int = 300
    ) -> None:
        self.executable = executable or shutil.which("tshark") or self._windows_default()
        self.timeout_seconds = timeout_seconds

    @staticmethod
    def _windows_default() -> str | None:
        candidate = Path(r"C:\Program Files\Wireshark\tshark.exe")
        return str(candidate) if candidate.is_file() else None

    def version(self) -> str:
        if not self.executable:
            raise TSharkError("TShark was not found. Install Wireshark with TShark.")

        result = subprocess.run(
            [self.executable, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if result.returncode != 0:
            raise TSharkError(result.stderr.strip() or "Unable to run TShark")
        return result.stdout.splitlines()[0] if result.stdout else "TShark available"

    def extract(
        self, capture_file: str | Path, display_filter: str | None = None
    ) -> list[PacketRecord]:
        path = Path(capture_file).expanduser().resolve()

        if not path.is_file():
            raise FileNotFoundError(f"Capture file does not exist: {path}")
        if path.suffix.lower() not in {".pcap", ".pcapng", ".cap"}:
            raise ValueError("Only .pcap, .pcapng and .cap files are supported")
        if not self.executable:
            raise TSharkError("TShark was not found. Install Wireshark with TShark.")

        command = [self.executable, "-n", "-r", str(path), "-T", "json"]
        if display_filter:
            command.extend(["-Y", display_filter])

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise TSharkError(
                f"TShark exceeded the {self.timeout_seconds}s timeout"
            ) from exc

        if result.returncode != 0:
            raise TSharkError(result.stderr.strip() or "TShark extraction failed")

        try:
            raw_packets = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise TSharkError("TShark returned invalid JSON") from exc

        packets = [packet_from_tshark_json(item) for item in raw_packets]
        return [packet for packet in packets if packet is not None]
