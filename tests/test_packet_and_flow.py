import json
import pytest
from packet_engine.models import PacketRecord
from packet_engine.tshark_extractor import packet_from_tshark_json
from packet_engine.flow_generator import FlowGenerator


def packet(ts, src="10.0.0.1", dst="10.0.0.2", sport=12345, dport=443, length=100, **kwargs):
    return PacketRecord(timestamp=ts, src_ip=src, dst_ip=dst, src_port=sport,
                        dst_port=dport, protocol="TCP", length=length, **kwargs)


def test_packet_validation():
    with pytest.raises(ValueError):
        PacketRecord(-1, "10.0.0.1", "10.0.0.2", "TCP", 10)
    with pytest.raises(ValueError):
        PacketRecord(1, "10.0.0.1", "10.0.0.2", "TCP", 10, src_port=70000)


def test_tshark_json_normalization():
    raw = {"_source": {"layers": {
        "frame.time_epoch": ["1700000000.125"], "frame.len": ["74"],
        "ip.src": ["10.0.0.1"], "ip.dst": ["10.0.0.2"],
        "tcp": {}, "tcp.srcport": ["51515"], "tcp.dstport": ["443"],
        "tcp.flags": ["0x0012"], "tls.handshake.extensions_server_name": ["example.test"]
    }}}
    parsed = packet_from_tshark_json(raw)
    assert parsed is not None
    assert parsed.protocol == "TCP"
    assert parsed.src_port == 51515
    assert parsed.tcp_flags == 0x12
    assert parsed.tls_server_name == "example.test"



def test_nested_tshark_json_normalization():
    # Shape emitted by current TShark JSON dissectors: protocol fields are
    # nested under their protocol layer and use layer_field_field names.
    raw = {"_source": {"layers": {
        "frame": {"frame_frame_time_epoch": "1700000000.125", "frame_frame_len": "74"},
        "ip": {"ip_ip_src": "10.0.0.1", "ip_ip_dst": "10.0.0.2"},
        "tcp": {"tcp_tcp_srcport": "51515", "tcp_tcp_dstport": "443", "tcp_tcp_flags": "0x0012"},
        "tls": {"tls_tls_handshake_extensions_server_name": "example.test"}
    }}}
    parsed = packet_from_tshark_json(raw)
    assert parsed is not None
    assert parsed.timestamp == 1700000000.125
    assert parsed.length == 74
    assert parsed.src_ip == "10.0.0.1"
    assert parsed.dst_ip == "10.0.0.2"
    assert parsed.src_port == 51515
    assert parsed.dst_port == 443
    assert parsed.tcp_flags == 0x12
    assert parsed.tls_server_name == "example.test"


def test_non_ip_packet_is_skipped():
    assert packet_from_tshark_json({"_source": {"layers": {"frame.time_epoch": ["1"]}}}) is None


def test_bidirectional_packets_aggregate_into_one_flow():
    packets = [packet(1), packet(2, src="10.0.0.2", dst="10.0.0.1", sport=443, dport=12345, length=80)]
    flows = FlowGenerator().consume(packets)
    assert len(flows) == 1
    flow = flows[0]
    assert flow.packet_count == 2
    assert flow.byte_count == 180
    assert flow.forward_packets == 1
    assert flow.reverse_packets == 1
    assert flow.duration == 1


def test_idle_timeout_splits_flow():
    flows = FlowGenerator(idle_timeout_seconds=5).consume([packet(1), packet(7)])
    assert len(flows) == 2
    assert [flow.packet_count for flow in flows] == [1, 1]


def test_dns_and_tls_metadata_are_deduplicated():
    generator = FlowGenerator()
    generator.add(packet(1, dns_query="example.test", tls_server_name="example.test"))
    generator.add(packet(2, dns_query="example.test", tls_server_name="example.test"))
    flow = generator.flush()[0]
    assert flow.dns_queries == ["example.test"]
    assert flow.tls_server_names == ["example.test"]


def test_empty_generator_flushes_cleanly():
    assert FlowGenerator().flush() == []
