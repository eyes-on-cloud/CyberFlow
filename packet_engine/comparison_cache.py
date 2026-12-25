
import hashlib
import json
from pathlib import Path

from packet_engine.pcap_pipeline import run_pcap_pipeline


ROOT_DIR = Path(__file__).resolve().parent.parent
CACHE_FILE = ROOT_DIR / "exports" / "comparison_cache.json"

REQUIRED_FILES = [
    "flows.csv",
    "features.csv",
    "anomaly_results.csv",
    "behavioral_results.csv",
    "unified_results.csv",
]

CACHE_FIELDS = [
    "capture_id",
    "capture_path",
    "result_dir",
    "tshark_version",
    "packet_count",
    "flow_count",
    "anomaly_count",
    "suspicious_windows",
    "correlated_anomalous_flows",
]


def get_file_hash(uploaded_file):
    """Return the SHA-256 hash of an uploaded PCAP file."""
    file_bytes = uploaded_file.getvalue()
    return hashlib.sha256(file_bytes).hexdigest()


def load_cache():
    """Load the persistent PCAP comparison cache."""
    if not CACHE_FILE.exists():
        return {}

    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as file:
            cache = json.load(file)

        return cache if isinstance(cache, dict) else {}

    except (json.JSONDecodeError, OSError):
        return {}


def save_cache(cache):
    """Save the cache safely using a temporary file."""
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)

    temp_file = CACHE_FILE.with_suffix(".tmp")

    with open(temp_file, "w", encoding="utf-8") as file:
        json.dump(cache, file, indent=4)

    temp_file.replace(CACHE_FILE)


def cached_result_is_valid(result):
    """Check whether the saved analysis files still exist."""
    result_dir = Path(result.get("result_dir", ""))

    if not result_dir.is_dir():
        return False

    return all(
        (result_dir / filename).is_file()
        for filename in REQUIRED_FILES
    )


def run_or_reuse_analysis(uploaded_file):
    """
    Reuse an existing analysis when the uploaded PCAP has
    an identical SHA-256 hash. Otherwise, run the full pipeline.
    """
    file_hash = get_file_hash(uploaded_file)
    cache = load_cache()

    cached_result = cache.get(file_hash)

    if cached_result and cached_result_is_valid(cached_result):
        result = dict(cached_result)
        result["result_dir"] = Path(result["result_dir"])
        result["capture_path"] = Path(result["capture_path"])

        return result, True

    # No valid cached result: analyse the uploaded PCAP.
    pipeline_result = run_pcap_pipeline(uploaded_file)

    # Store only the fields needed by comparison and history.
    cache_entry = {
        key: str(pipeline_result[key])
        if key in ("capture_path", "result_dir")
        else pipeline_result[key]
        for key in CACHE_FIELDS
    }

    cache[file_hash] = cache_entry
    save_cache(cache)

    return pipeline_result, False
