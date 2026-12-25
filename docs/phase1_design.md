# Phase 1 design notes

## Pipeline
PCAP/PCAPNG -> TShark (`-n -r <file> -T json`) -> normalized `PacketRecord` -> `FlowGenerator` -> `FlowRecord` -> JSON/CSV export.

## Packet-level fields
Timestamp, source/destination IP, transport protocol, source/destination ports, frame length, TCP flags, DNS query name and visible TLS server name.

## Flow-level fields
First/last seen, duration, packet and byte totals, forward/reverse packet and byte totals, bitwise TCP flag union, unique DNS query names and unique TLS server names.

## Safety
TShark is invoked with a list of arguments and `shell=False` (the subprocess default). Input paths are resolved and extension-checked. Display filters are passed as a single argument. Packet payload bytes are not extracted or persisted. Use only captures you are authorized to analyze.
