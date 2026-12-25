
from pathlib import Path
from uuid import uuid4
from .flow_generator import FlowGenerator
from .tshark_extractor import TSharkExtractor, TSharkError
import numpy as np
import pandas as pd
import joblib
from .behavioral_detector import BehavioralPortScanDetector

# Project configuration
PROJECT_ROOT = Path(__file__).resolve().parent.parent
UPLOAD_DIR = PROJECT_ROOT / "datasets" / "uploads"
MODEL_FILE = PROJECT_ROOT / "models" / "isolation_forest.joblib"
MAX_FILE_SIZE_MB = 200

PCAP_SIGNATURES = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}


def validate_and_save_pcap(uploaded_file):
    """Validate and save an uploaded PCAP/PCAPNG file."""

    if uploaded_file is None:
        raise ValueError("No file was uploaded.")

    extension = Path(uploaded_file.name).suffix.lower()

    if extension not in {".pcap", ".pcapng", ".cap"}:
        raise ValueError("Unsupported capture file format.")

    file_data = uploaded_file.getvalue()

    if not file_data:
        raise ValueError("The uploaded file is empty.")

    if len(file_data) > MAX_FILE_SIZE_MB * 1024 * 1024:
        raise ValueError(
            f"File exceeds the {MAX_FILE_SIZE_MB} MB upload limit."
        )

    if len(file_data) < 4 or file_data[:4] not in PCAP_SIGNATURES:
        raise ValueError("Invalid PCAP/PCAPNG file signature.")

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

    filename = f"capture_{uuid4().hex}{extension}"
    saved_path = UPLOAD_DIR / filename

    saved_path.write_bytes(file_data)

    return saved_path


def extract_packets(capture_file):
    """
    Extract normalized packets from a PCAP/PCAPNG file using TShark.

    Returns:
        list[PacketRecord]
    """

    extractor = TSharkExtractor(timeout_seconds=300)

    # Verify TShark availability
    version = extractor.version()

    # Extract packets
    packets = extractor.extract(capture_file)

    if not packets:
        raise ValueError(
            "No supported IP packets were extracted from this capture."
        )

    return {
        "tshark_version": version,
        "packet_count": len(packets),
        "packets": packets
    }

def generate_flows(packets, idle_timeout_seconds=60.0):
    """
    Generate bidirectional network flows from extracted packets.

    Args:
        packets: Iterable of PacketRecord objects.
        idle_timeout_seconds: Flow idle timeout.

    Returns:
        list[FlowRecord]
    """

    generator = FlowGenerator(
        idle_timeout_seconds=idle_timeout_seconds
    )

    flows = generator.consume(packets, flush=True)

    if not flows:
        raise ValueError("No network flows could be generated.")

    return flows

SELECTED_FEATURES = [
    "packet_count",
    "byte_count",
    "tcp_syn_count",
    "tcp_ack_count",
    "tcp_fin_count",
    "tcp_rst_count",
    "duration",
    "packets_per_second",
    "average_packet_size",
    "inter_arrival_min",
    "inter_arrival_max",
    "mean_inter_arrival_time",
]


def generate_features(flows):
    """
    Generate the 12 selected ML features directly from FlowRecord objects.

    Returns:
        pandas.DataFrame containing the feature matrix.
    """

    if not flows:
        raise ValueError("No flows available for feature generation.")

    # Convert FlowRecord objects into dictionaries
    flow_data = pd.DataFrame([
        flow.to_dict() for flow in flows
    ])

    missing_columns = [
        column for column in SELECTED_FEATURES
        if column not in flow_data.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Required features missing: {missing_columns}"
        )

    # Select the exact features used by Isolation Forest
    feature_df = flow_data[SELECTED_FEATURES].copy()

    # Validate feature matrix
    if feature_df.isna().any().any():
        raise ValueError("Missing values found in feature matrix.")

    if not np.isfinite(feature_df.to_numpy()).all():
        raise ValueError("Infinite or invalid values found.")

    return feature_df

def detect_ml_anomalies(flows, feature_df):
    """
    Load the existing Isolation Forest model and detect
    anomalous flows in a newly processed PCAP.
    """

    if not MODEL_FILE.exists():
        raise FileNotFoundError(
            f"Trained Isolation Forest model not found: {MODEL_FILE}"
        )

    if len(flows) != len(feature_df):
        raise ValueError(
            "Flow and feature row counts do not match."
        )

    # Load the previously trained model
    model_bundle = joblib.load(MODEL_FILE)

    model = model_bundle["model"]
    expected_features = model_bundle["feature_columns"]

    # Ensure the uploaded capture uses the same feature order
    if list(feature_df.columns) != expected_features:
        raise ValueError(
            "Feature columns do not match the trained model."
        )

    # Generate predictions and anomaly scores
    predictions = model.predict(feature_df)
    scores = model.decision_function(feature_df)

    # Combine flow information with detection results
    results = pd.DataFrame([
        flow.to_dict() for flow in flows
    ])

    results["anomaly_score"] = scores
    results["prediction"] = predictions

    results["status"] = np.where(
        predictions == -1,
        "Anomaly",
        "Normal"
    )

    # Most unusual flows appear first
    results = results.sort_values(
        by="anomaly_score",
        ascending=True
    ).reset_index(drop=True)

    return results

def detect_behavioral_activity(packets):
    """
    Analyse extracted packets for suspicious TCP scanning behaviour.

    Returns:
        pandas.DataFrame containing behavioural detection results.
    """

    if not packets:
        raise ValueError(
            "No packets available for behavioural analysis."
        )

    detector = BehavioralPortScanDetector()

    assessments = detector.analyze(packets)

    if not assessments:
        return pd.DataFrame()

    results = pd.DataFrame([
        assessment.to_dict()
        for assessment in assessments
    ])

    return results

def correlate_detection_results(ml_results, behavioral_results):
    """
    Correlate anomalous flows with suspicious behavioural windows.

    A flow is correlated when:
    - Its source IP matches the window source IP.
    - Its time interval overlaps the behavioural window.
    """

    if ml_results.empty:
        raise ValueError("ML detection results are empty.")

    if behavioral_results.empty:
        results = ml_results.copy()
        results["correlated_scan"] = False
        results["scan_type"] = "none"
        results["combined_status"] = np.where(
            results["status"] == "Anomaly",
            "flow_anomaly_only",
            "normal"
        )
        return results

    results = ml_results.copy()

    correlated_scan = []
    matched_scan_types = []

    for _, flow in results.iterrows():

        matches = behavioral_results[
            (behavioral_results["source_ip"] == flow["src_ip"])
            &
            (behavioral_results["suspicious"] == True)
            &
            (
                flow["first_seen"]
                <= behavioral_results["window_start"]
                + behavioral_results["window_seconds"]
            )
            &
            (
                flow["last_seen"]
                >= behavioral_results["window_start"]
            )
        ]

        correlated_scan.append(not matches.empty)

        if matches.empty:
            matched_scan_types.append("none")
        else:
            matched_scan_types.append(
                ", ".join(sorted(matches["scan_type"].unique()))
            )

    results["correlated_scan"] = correlated_scan
    results["scan_type"] = matched_scan_types

    results["combined_status"] = np.select(
        [
            (results["status"] == "Anomaly")
            & results["correlated_scan"],

            (results["status"] == "Anomaly")
            & ~results["correlated_scan"],

            (results["status"] == "Normal")
            & results["correlated_scan"]
        ],
        [
            "combined_evidence",
            "flow_anomaly_only",
            "behavioural_scan_only"
        ],
        default="normal"
    )

    return results

def export_pipeline_results(
    capture_id,
    flows,
    feature_df,
    ml_results,
    behavioral_results,
    unified_results
):
    """
    Export all analysis results into a dedicated capture folder.
    """

    from .exporters import export_csv

    result_dir = UPLOAD_DIR / capture_id / "results"
    result_dir.mkdir(parents=True, exist_ok=True)

    # Export generated network flows
    export_csv(
        flows,
        result_dir / "flows.csv"
    )

    # Export ML features
    feature_df.to_csv(
        result_dir / "features.csv",
        index=False
    )

    # Export ML anomaly results
    ml_results.to_csv(
        result_dir / "anomaly_results.csv",
        index=False
    )

    # Export behavioural analysis
    behavioral_results.to_csv(
        result_dir / "behavioral_results.csv",
        index=False
    )

    # Export unified detection results
    unified_results.to_csv(
        result_dir / "unified_results.csv",
        index=False
    )

    return result_dir

def run_pcap_pipeline(uploaded_file):
    """
    Run the complete CyberFlow analysis pipeline for an uploaded PCAP.
    """

    # 1. Validate and save the uploaded capture
    capture_path = validate_and_save_pcap(uploaded_file)
    capture_id = capture_path.stem

    try:
        # 2. Extract packets using TShark
        extraction = extract_packets(capture_path)
        packets = extraction["packets"]

        # 3. Generate network flows
        flows = generate_flows(packets)

        # 4. Generate ML features
        feature_df = generate_features(flows)

        # 5. Detect ML anomalies
        ml_results = detect_ml_anomalies(
            flows,
            feature_df
        )

        # 6. Detect suspicious behavioural activity
        behavioral_results = detect_behavioral_activity(
            packets
        )

        # 7. Correlate both detection systems
        unified_results = correlate_detection_results(
            ml_results,
            behavioral_results
        )

        # 8. Export all results
        result_dir = export_pipeline_results(
            capture_id,
            flows,
            feature_df,
            ml_results,
            behavioral_results,
            unified_results
        )

        return {
            "capture_id": capture_id,
            "capture_path": str(capture_path),
            "result_dir": str(result_dir),
            "tshark_version": extraction["tshark_version"],
            "packet_count": len(packets),
            "flow_count": len(flows),
            "anomaly_count": int(
                (ml_results["status"] == "Anomaly").sum()
            ),
            "suspicious_windows": int(
                behavioral_results["suspicious"].sum()
            ),
            "correlated_anomalous_flows": int(
                (
                    (unified_results["status"] == "Anomaly")
                    & unified_results["correlated_scan"]
                ).sum()
            ),
            "unified_results": unified_results,
            "behavioral_results": behavioral_results,
        }

    except Exception:
        # Remove an incomplete capture directory after a failure
        import shutil

        shutil.rmtree(
            UPLOAD_DIR / capture_id,
            ignore_errors=True
        )
        raise
