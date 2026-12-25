"""CLI: extract packets from a PCAP and export bidirectional flows."""
import argparse
from packet_engine.tshark_extractor import TSharkExtractor
from packet_engine.flow_generator import FlowGenerator
from packet_engine.exporters import export_csv, export_json


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", help="Input .pcap or .pcapng file")
    parser.add_argument("--filter", dest="display_filter", help="Optional Wireshark display filter")
    parser.add_argument("--timeout", type=float, default=60.0, help="Flow idle timeout in seconds")
    parser.add_argument("--out", default="exports", help="Output directory")
    args = parser.parse_args()
    extractor = TSharkExtractor()
    print(extractor.version())
    packets = extractor.extract(args.pcap, args.display_filter)
    flows = FlowGenerator(args.timeout).consume(packets)
    export_json(flows, f"{args.out}/flows.json")
    export_csv(flows, f"{args.out}/flows.csv")
    print(f"Extracted {len(packets)} IP packets into {len(flows)} flows.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
