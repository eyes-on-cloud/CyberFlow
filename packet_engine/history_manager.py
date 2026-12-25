import json
from datetime import datetime
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent
HISTORY_FILE = ROOT_DIR / "exports" / "analysis_history.json"


def load_history():
    """Load previously saved PCAP analysis records."""

    if not HISTORY_FILE.exists():
        return []

    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as file:
            history = json.load(file)

        return history if isinstance(history, list) else []

    except (json.JSONDecodeError, OSError):
        return []


def save_history(history):
    """Save analysis history to JSON."""

    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)

    temp_file = HISTORY_FILE.with_suffix(".tmp")

    with open(temp_file, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=4)

    temp_file.replace(HISTORY_FILE)


def add_analysis_record(result):
    """Add a successful PCAP analysis to persistent history."""

    history = load_history()

    capture_id = result["capture_id"]

    # Avoid duplicate records for the same capture.
    if any(record["capture_id"] == capture_id for record in history):
        return history

    record = {
        "capture_id": capture_id,
        "timestamp": datetime.now().astimezone().isoformat(
            timespec="seconds"
        ),
        "packet_count": int(result["packet_count"]),
        "flow_count": int(result["flow_count"]),
        "anomaly_count": int(result["anomaly_count"]),
        "suspicious_windows": int(result["suspicious_windows"]),
        "correlated_anomalous_flows": int(
            result["correlated_anomalous_flows"]
        ),
        "tshark_version": result["tshark_version"].split("(")[0].strip()
    }

    history.append(record)
    save_history(history)

    return history