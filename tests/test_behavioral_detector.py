
import pytest

from packet_engine.models import PacketRecord
from packet_engine.behavioral_detector import (
    BehavioralPortScanDetector,
    DetectorConfig,
)


def make_packet(
    timestamp,
    dst_port,
    flags=0x02,
    src="10.0.0.1",
    dst="10.0.0.2",
    protocol="TCP",
):
    return PacketRecord(
        timestamp=timestamp,
        src_ip=src,
        dst_ip=dst,
        src_port=50000,
        dst_port=dst_port,
        protocol=protocol,
        length=60,
        tcp_flags=flags,
    )


def test_normal_traffic_is_not_flagged():
    packets = [
        make_packet(0.1, 80),
        make_packet(0.2, 443),
        make_packet(0.3, 80),
        make_packet(0.4, 443),
    ]

    detector = BehavioralPortScanDetector()
    results = detector.analyze(packets)

    assert len(results) == 1
    assert results[0].suspicious is False
    assert results[0].unique_destination_ports == 2


def test_many_unique_syn_ports_are_flagged():
    packets = [
        make_packet(0.1 + i * 0.001, 1000 + i)
        for i in range(30)
    ]

    detector = BehavioralPortScanDetector()
    results = detector.analyze(packets)

    assert len(results) == 1
    result = results[0]

    assert result.suspicious is True
    assert result.syn_packets == 30
    assert result.unique_destination_ports == 30
    assert result.syn_rate == 30.0
    assert result.scan_type == "vertical_port_scan"


def test_repeated_attempts_to_same_port_are_counted():
    packets = [
        make_packet(0.1 + i * 0.01, 443)
        for i in range(25)
    ]

    config = DetectorConfig(
        min_unique_ports=1,
        min_syn_packets=20,
        min_syn_rate=10,
    )

    detector = BehavioralPortScanDetector(config)
    results = detector.analyze(packets)

    result = results[0]

    assert result.syn_packets == 25
    assert result.unique_destination_ports == 1
    assert result.repeated_attempts == 24
    assert result.suspicious is False
    assert result.scan_type == "repeated_connection_attempts"


def test_syn_ack_packets_are_not_initial_syn_requests():
    packets = [
        make_packet(0.1 + i * 0.001, 1000 + i, flags=0x12)
        for i in range(30)
    ]

    detector = BehavioralPortScanDetector()
    results = detector.analyze(packets)

    result = results[0]

    assert result.syn_packets == 0
    assert result.unique_destination_ports == 0
    assert result.suspicious is False


def test_different_time_windows_are_separated():
    packets = [
        make_packet(0.1 + i * 0.001, 1000 + i)
        for i in range(25)
    ]

    packets += [
        make_packet(2.1 + i * 0.001, 2000 + i)
        for i in range(25)
    ]

    detector = BehavioralPortScanDetector()
    results = detector.analyze(packets)

    assert len(results) == 2
    assert all(result.suspicious for result in results)


def test_non_tcp_packets_are_ignored():
    packets = [
        make_packet(0.1, 80, protocol="UDP"),
    ]

    detector = BehavioralPortScanDetector()
    results = detector.analyze(packets)

    assert results == []


def test_invalid_configuration_is_rejected():
    with pytest.raises(ValueError):
        DetectorConfig(window_seconds=0)

    with pytest.raises(ValueError):
        DetectorConfig(min_unique_ports=0)

def test_horizontal_scan_is_classified():
    packets = [
        make_packet(
            timestamp=0.1 + i * 0.001,
            dst_port=443,
            dst=f"10.0.1.{i + 1}",
        )
        for i in range(30)
    ]

    detector = BehavioralPortScanDetector()
    results = detector.analyze(packets)

    result = results[0]

    assert result.suspicious is True
    assert result.scan_type == "horizontal_port_scan"
    assert result.unique_destination_ips == 30
    assert result.unique_destination_ports == 1


def test_mixed_scan_is_classified():
    packets = [
        make_packet(
            timestamp=0.1 + i * 0.001,
            dst_port=1000 + i,
            dst=f"10.0.1.{i + 1}",
        )
        for i in range(30)
    ]

    detector = BehavioralPortScanDetector()
    results = detector.analyze(packets)

    result = results[0]

    assert result.suspicious is True
    assert result.scan_type == "mixed_scan"
    assert result.unique_destination_ips == 30
    assert result.unique_destination_ports == 30
