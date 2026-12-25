# CyberFlow — Phase 1

Phase 1 implements offline packet extraction and bidirectional flow generation.

## Requirements
- Python 3.11+ (code is written for Python 3.11 compatibility)
- Wireshark installed with the TShark command-line component
- TShark available on PATH, or installed at `C:\\Program Files\\Wireshark\\tshark.exe`

No packet payload is retained. Only packet metadata is extracted. TLS metadata is limited to fields visible in the capture (for example, a ClientHello SNI); encrypted application contents are not inspected.

## Windows PowerShell setup
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Check TShark:
```powershell
tshark --version
tshark -D
```

If TShark is installed but not on PATH, use:
```powershell
& 'C:\Program Files\Wireshark\\tshark.exe' --version
$env:Path += ';C:\Program Files\Wireshark'
```

## Run tests
```powershell
python -m pytest -q
```

## Analyze a PCAP
```powershell
python -m scripts.analyze_pcap path\to\capture.pcapng --out exports
```
Optional display filter and idle timeout:
```powershell
python -m scripts.analyze_pcap capture.pcap --filter 'ip or ipv6' --timeout 60
```

Outputs: `exports/flows.json` and `exports/flows.csv`.

## Flow definition
A flow is keyed by transport protocol and the unordered pair of `(IP address, port)` endpoints. The first packet defines the forward direction; reverse packets are counted separately. A flow is closed when the gap between packets exceeds the configurable idle timeout (default 60 seconds). TCP FIN/RST-based early closure is not implemented in this first iteration.

## Current limitations
- Offline PCAP/PCAPNG only; live capture management is a later phase.
- TShark must be installed separately.
- Flow extraction currently processes TShark JSON in memory; large-file streaming/chunking will be addressed in a later phase.
- Non-IP frames are skipped.
- No packet payloads are saved.
