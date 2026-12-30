import sys
from pathlib import Path
import json

import pandas as pd
import plotly.express as px
import streamlit as st


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
from packet_engine.pcap_pipeline import run_pcap_pipeline
from packet_engine.comparison_cache import run_or_reuse_analysis
from packet_engine.history_manager import add_analysis_record, load_history
from packet_engine.pcap_comparator import (
    compare_capture_metrics,
    compare_protocol_distribution,
    compare_top_ports
)
EXPORT_DIR = ROOT_DIR / "exports"

ANOMALY_FILE = EXPORT_DIR / "anomaly_results.csv"
SCAN_FILE = EXPORT_DIR / "port_scan_results.csv"
UNIFIED_FILE = EXPORT_DIR / "unified_events.csv"
SUMMARY_FILE = EXPORT_DIR / "unified_summary.json"
SOURCE_FILE = EXPORT_DIR / "source_ip_threat_summary.csv"


st.set_page_config(
    page_title="CyberFlow | Network Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# --------------------------------------------------
# CUSTOM STYLING
# --------------------------------------------------

st.markdown("""
<style>
    .main {
        background-color: #0b1120;
    }

    [data-testid="stSidebar"] {
        background-color: #111827;
    }

    [data-testid="stMetric"] {
        background-color: #172033;
        border: 1px solid #263449;
        padding: 18px;
        border-radius: 12px;
    }

    h1, h2, h3 {
        color: #e5e7eb;
    }

    .subtitle {
        color: #94a3b8;
        font-size: 15px;
    }
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# DATA LOADING
# --------------------------------------------------

@st.cache_data
def load_csv(path):
    if not path.exists():
        return pd.DataFrame()

    return pd.read_csv(path)


@st.cache_data
def load_json(path):
    if not path.exists():
        return {}

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


# The baseline files remain available as the original reference dataset.
baseline_data = {
    "anomalies": load_csv(ANOMALY_FILE),
    "scans": load_csv(SCAN_FILE),
    "events": load_csv(UNIFIED_FILE),
    "source_summary": load_csv(SOURCE_FILE),
    "summary": load_json(SUMMARY_FILE),
    "flows": load_csv(EXPORT_DIR / "flows.csv"),
}


def build_uploaded_events(unified_df):
    """Convert per-flow upload results into investigation event records."""
    if unified_df.empty:
        return pd.DataFrame(columns=[
            "event_type", "source_ip", "window_start", "window_seconds",
            "scan_type", "suspicious", "syn_packets", "syn_rate",
            "unique_destination_ports", "unique_destination_ips",
            "repeated_attempts", "anomalous_flow_count",
            "lowest_anomaly_score", "evidence"
        ])

    data = unified_df.copy()
    if "combined_status" not in data.columns:
        return pd.DataFrame()

    data = data[data["combined_status"].astype(str).str.lower() != "normal"].copy()
    if data.empty:
        return pd.DataFrame()

    data["event_type"] = data["combined_status"].replace({
        "behavioural_scan_only": "behavioural_scan_only"
    })
    data["source_ip"] = data.get("src_ip", "")
    data["window_start"] = pd.to_numeric(
        data["first_seen"] if "first_seen" in data.columns else pd.Series(index=data.index, dtype=float),
        errors="coerce"
    )
    last_seen = pd.to_numeric(
        data["last_seen"] if "last_seen" in data.columns else pd.Series(index=data.index, dtype=float),
        errors="coerce"
    )
    data["window_seconds"] = (last_seen - data["window_start"]).clip(lower=0)
    data["scan_type"] = data.get("scan_type", "not_detected")
    data["suspicious"] = data.get("correlated_scan", False)
    data["syn_packets"] = 0
    data["syn_rate"] = 0.0
    data["unique_destination_ports"] = 0
    data["unique_destination_ips"] = 0
    data["repeated_attempts"] = 0
    data["anomalous_flow_count"] = (
        data.get("status", pd.Series(index=data.index, dtype=str))
        .astype(str).str.lower().eq("anomaly").astype(int)
    )
    data["lowest_anomaly_score"] = pd.to_numeric(
        data["anomaly_score"] if "anomaly_score" in data.columns
        else pd.Series(index=data.index, dtype=float), errors="coerce"
    )
    data["evidence"] = data["event_type"].map({
        "combined_evidence": "Flow anomaly correlated with suspicious scan behaviour",
        "flow_anomaly_only": "Isolation Forest flow anomaly without correlated scan evidence",
        "behavioural_scan_only": "Suspicious behavioural activity correlated with this flow",
    }).fillna("Detection evidence from uploaded capture")

    columns = [
        "event_type", "source_ip", "window_start", "window_seconds",
        "scan_type", "suspicious", "syn_packets", "syn_rate",
        "unique_destination_ports", "unique_destination_ips",
        "repeated_attempts", "anomalous_flow_count",
        "lowest_anomaly_score", "evidence"
    ]
    return data[columns].reset_index(drop=True)


def build_uploaded_source_summary(unified_df, scan_df):
    """Build source-IP intelligence directly from the active upload."""
    if unified_df.empty or "src_ip" not in unified_df.columns:
        return pd.DataFrame()

    rows = []
    for source_ip, group in unified_df.groupby("src_ip"):
        source_scans = (
            scan_df[scan_df["source_ip"].astype(str) == str(source_ip)]
            if not scan_df.empty and "source_ip" in scan_df.columns
            else pd.DataFrame()
        )
        suspicious_scans = (
            source_scans[
                source_scans["suspicious"].astype(str).str.lower().isin(["true", "1"])
            ]
            if not source_scans.empty and "suspicious" in source_scans.columns
            else pd.DataFrame()
        )
        anomalous = (
            group["status"].astype(str).str.lower().eq("anomaly")
            if "status" in group.columns else pd.Series(False, index=group.index)
        )
        correlated = (
            group["correlated_scan"].astype(str).str.lower().isin(["true", "1"])
            if "correlated_scan" in group.columns else pd.Series(False, index=group.index)
        )
        combined = (
            group["combined_status"].astype(str).eq("combined_evidence")
            if "combined_status" in group.columns else pd.Series(False, index=group.index)
        )
        scan_types = (
            source_scans["scan_type"].value_counts().to_dict()
            if not source_scans.empty and "scan_type" in source_scans.columns else {}
        )
        scores = pd.to_numeric(
            group["anomaly_score"] if "anomaly_score" in group.columns
            else pd.Series(dtype=float), errors="coerce"
        )
        syn_rates = (
            pd.to_numeric(source_scans["syn_rate"], errors="coerce")
            if not source_scans.empty and "syn_rate" in source_scans.columns
            else pd.Series(dtype=float)
        )
        port_counts = (
            pd.to_numeric(source_scans["unique_destination_ports"], errors="coerce")
            if not source_scans.empty and "unique_destination_ports" in source_scans.columns
            else pd.Series(dtype=float)
        )

        rows.append({
            "source_ip": source_ip,
            "total_flows": len(group),
            "anomalous_flows": int(anomalous.sum()),
            "suspicious_scan_windows": len(suspicious_scans),
            "scan_types": json.dumps(scan_types),
            "correlated_anomalous_flows": int((anomalous & correlated).sum()),
            "max_syn_rate": float(syn_rates.max()) if syn_rates.notna().any() else 0,
            "max_unique_destination_ports": int(port_counts.max()) if port_counts.notna().any() else 0,
            "lowest_anomaly_score": float(scores.min()) if scores.notna().any() else None,
            "assessment": (
                "Multiple detection signals" if anomalous.any() and not suspicious_scans.empty
                else "Flow anomalies detected" if anomalous.any()
                else "Suspicious behavioural activity" if not suspicious_scans.empty
                else "No suspicious activity detected by current detectors"
            ),
        })
    return pd.DataFrame(rows)


def build_uploaded_summary(anomaly_df, scan_df, unified_df, event_df):
    """Calculate overview metrics from the selected uploaded capture."""
    anomaly_count = (
        int(anomaly_df["status"].astype(str).str.lower().eq("anomaly").sum())
        if not anomaly_df.empty and "status" in anomaly_df.columns else 0
    )
    suspicious_count = (
        int(scan_df["suspicious"].astype(str).str.lower().isin(["true", "1"]).sum())
        if not scan_df.empty and "suspicious" in scan_df.columns else 0
    )
    correlated_count = (
        int((
            unified_df["status"].astype(str).str.lower().eq("anomaly")
            & unified_df["correlated_scan"].astype(str).str.lower().isin(["true", "1"])
        ).sum())
        if not unified_df.empty and {"status", "correlated_scan"}.issubset(unified_df.columns)
        else 0
    )
    event_counts = (
        event_df["event_type"].value_counts().to_dict()
        if not event_df.empty and "event_type" in event_df.columns else {}
    )
    return {
        "total_flows": len(anomaly_df),
        "anomalous_flows": anomaly_count,
        "normal_flows": max(len(anomaly_df) - anomaly_count, 0),
        "total_scan_windows": len(scan_df),
        "suspicious_scan_windows": suspicious_count,
        "correlated_anomalous_flows": correlated_count,
        "unified_event_counts": event_counts,
        "total_unified_events": len(event_df),
    }


# --------------------------------------------------
# VALIDATE INPUT FILES
# --------------------------------------------------

required_files = {
    "Anomaly results": ANOMALY_FILE,
    "Port scan results": SCAN_FILE,
    "Unified events": UNIFIED_FILE,
    "Unified summary": SUMMARY_FILE,
    "Source IP summary": SOURCE_FILE,
}

missing_files = [
    name for name, path in required_files.items()
    if not path.exists()
]

if missing_files:
    st.error(
        "Some required CyberFlow files are missing: "
        + ", ".join(missing_files)
    )
    st.stop()


# --------------------------------------------------
# HEADER
# --------------------------------------------------

st.title("🛡️ CyberFlow")
st.markdown(
    '<p class="subtitle">'
    'Intelligent Network Traffic Analysis & Anomaly Detection'
    '</p>',
    unsafe_allow_html=True,
)

st.divider()


# --------------------------------------------------
# SIDEBAR
# --------------------------------------------------


# --------------------------------------------------
# PREMIUM CYBERFLOW SIDEBAR
# --------------------------------------------------

st.markdown("""
<style>
[data-testid="stSidebar"] {
    background: #101C32;
}

[data-testid="stSidebar"] * {
    color: #E2E8F0;
}

[data-testid="stSidebar"] button {
    border-radius: 8px;
    border: 1px solid transparent;
    text-align: left;
    transition: all 0.2s ease;
}

[data-testid="stSidebar"] button:hover {
    background: #294568;
    border-color: #60A5FA;
}

[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] h2 {
    color: #FFFFFF;
}
</style>
""", unsafe_allow_html=True)

st.sidebar.markdown(
    """
    <div style="padding:12px 4px 18px 4px;">
        <div style="font-size:25px;font-weight:800;color:#FFFFFF;">
            🛡️ CYBERFLOW
        </div>
        <div style="font-size:12px;color:#94A3B8;">
            NETWORK SECURITY MONITORING
        </div>
        <div style="height:3px;background:#3B82F6;
                    border-radius:5px;margin-top:14px;"></div>
    </div>
    """,
    unsafe_allow_html=True
)

# Remember selected page
if "active_page" not in st.session_state:
    st.session_state.active_page = "Overview"


def sidebar_navigation(label, icon):
    is_active = st.session_state.active_page == label

    if st.sidebar.button(
        f"{icon}  {label}",
        key=f"nav_{label}",
        use_container_width=True,
        type="primary" if is_active else "secondary"
    ):
        st.session_state.active_page = label
        st.rerun()


# MONITORING
st.sidebar.caption("MONITORING")

sidebar_navigation("Overview", "📊")
sidebar_navigation("PCAP Upload & Analysis", "📂")
sidebar_navigation("Network Traffic", "🌐")

st.sidebar.divider()

# THREAT DETECTION
st.sidebar.caption("THREAT DETECTION")

sidebar_navigation("Anomaly Detection", "🚨")
sidebar_navigation("Behavioural Detection", "🔍")
sidebar_navigation("Unified Analysis", "🛡️")
sidebar_navigation("Event Investigation", "📋")

st.sidebar.divider()

# INTELLIGENCE
st.sidebar.caption("INTELLIGENCE")

sidebar_navigation("Source IP Intelligence", "🌍")
sidebar_navigation("Protocol & Service Intelligence", "🔗")
sidebar_navigation("Suspicious Port & Connection Analysis", "⚠️")
sidebar_navigation("IP Investigation", "🔎")

st.sidebar.divider()

# ANALYTICS
st.sidebar.caption("ANALYTICS")

sidebar_navigation("PCAP Comparison", "⚖️")
sidebar_navigation("Big Data Analytics", "📈")

# Active page used by the existing dashboard routing
page = st.session_state.active_page

st.sidebar.divider()

# Select the active capture for every dashboard section.
BASELINE_DATASET_ID = "__baseline__"
history_records = load_history()
available_captures = []
for record in history_records:
    capture_id = record.get("capture_id")
    result_dir = ROOT_DIR / "datasets" / "uploads" / str(capture_id) / "results"
    expected = [
        "flows.csv", "anomaly_results.csv",
        "behavioral_results.csv", "unified_results.csv"
    ]
    if capture_id and all((result_dir / name).is_file() for name in expected):
        available_captures.append(record)

available_captures.sort(key=lambda item: item.get("timestamp", ""), reverse=True)
capture_labels = {
    BASELINE_DATASET_ID: "Original dataset — java_rmi2.pcap"
}
for record in available_captures:
    capture_id = record["capture_id"]
    timestamp = record.get("timestamp", "")
    short_time = timestamp.replace("T", " ")[:16] if timestamp else "date unavailable"
    capture_labels[capture_id] = f"Uploaded capture — {capture_id[:12]} ({short_time})"

if "active_dataset_id" not in st.session_state:
    st.session_state.active_dataset_id = (
        available_captures[0]["capture_id"]
        if available_captures else BASELINE_DATASET_ID
    )

if "active_dataset_selector" not in st.session_state:
    st.session_state.active_dataset_selector = st.session_state.active_dataset_id

valid_dataset_ids = [BASELINE_DATASET_ID] + [
    item["capture_id"] for item in available_captures
]
if st.session_state.active_dataset_id not in valid_dataset_ids:
    st.session_state.active_dataset_id = BASELINE_DATASET_ID

st.sidebar.caption("ACTIVE DATASET")
selected_dataset_id = st.sidebar.selectbox(
    "Dashboard data source",
    options=valid_dataset_ids,
    format_func=lambda value: capture_labels.get(value, value),
    key="active_dataset_selector",
)
st.session_state.active_dataset_id = selected_dataset_id

if selected_dataset_id == BASELINE_DATASET_ID:
    anomalies = baseline_data["anomalies"]
    scans = baseline_data["scans"]
    events = baseline_data["events"]
    source_summary = baseline_data["source_summary"]
    summary = baseline_data["summary"]
    flows = baseline_data["flows"]
    active_dataset_label = "java_rmi2.pcap"
else:
    active_result_dir = ROOT_DIR / "datasets" / "uploads" / selected_dataset_id / "results"
    anomalies = load_csv(active_result_dir / "anomaly_results.csv")
    scans = load_csv(active_result_dir / "behavioral_results.csv")
    flows = load_csv(active_result_dir / "flows.csv")
    uploaded_unified = load_csv(active_result_dir / "unified_results.csv")
    events = build_uploaded_events(uploaded_unified)
    source_summary = build_uploaded_source_summary(uploaded_unified, scans)
    summary = build_uploaded_summary(anomalies, scans, uploaded_unified, events)
    active_dataset_label = f"Uploaded capture {selected_dataset_id[:12]}"

st.sidebar.caption("CURRENT DATASET")
st.sidebar.write(f"📁 {active_dataset_label}")

if st.sidebar.button(
    "🔄 Refresh Dashboard",
    use_container_width=True
):
    st.cache_data.clear()
    st.rerun()


# --------------------------------------------------
# HELPER FUNCTIONS
# --------------------------------------------------

def show_metric_row(metrics):
    columns = st.columns(len(metrics))

    for column, (label, value) in zip(columns, metrics):
        column.metric(label, value)


def empty_message():
    st.info("No data is available for this section.")


# --------------------------------------------------
# OVERVIEW
# --------------------------------------------------

if page == "Overview":

    st.header("Network Security Overview")

    total_flows = summary.get("total_flows", len(anomalies))
    anomalous_flows = summary.get(
        "anomalous_flows", 0
    )
    normal_flows = summary.get(
        "normal_flows", 0
    )
    total_windows = summary.get(
        "total_scan_windows", len(scans)
    )
    suspicious_windows = summary.get(
        "suspicious_scan_windows", 0
    )
    correlated_flows = summary.get(
        "correlated_anomalous_flows", 0
    )

    show_metric_row([
        ("Total Flows", f"{total_flows:,}"),
        ("Anomalous Flows", f"{anomalous_flows:,}"),
        ("Normal Flows", f"{normal_flows:,}"),
        ("Suspicious Scan Windows", f"{suspicious_windows:,}"),
    ])

    st.markdown("### Detection Summary")

    col1, col2 = st.columns(2)

    with col1:
        st.metric(
            "Total Scan Windows",
            f"{total_windows:,}"
        )

    with col2:
        st.metric(
            "Correlated Anomalous Flows",
            f"{correlated_flows:,}"
        )

    st.divider()

    st.subheader("Flow Classification")

    if not anomalies.empty and "status" in anomalies.columns:

        status_counts = (
            anomalies["status"]
            .astype(str)
            .value_counts()
            .reset_index()
        )

        status_counts.columns = ["Status", "Count"]

        fig = px.pie(
            status_counts,
            names="Status",
            values="Count",
            hole=0.55,
            title="Normal vs Anomalous Flows",
        )

        st.plotly_chart(fig, use_container_width=True)

    else:
        empty_message()

    st.subheader("Unified Event Distribution")

    event_counts = summary.get(
        "unified_event_counts", {}
    )

    if event_counts:
        event_df = pd.DataFrame(
            list(event_counts.items()),
            columns=["Event Type", "Count"]
        )

        fig = px.bar(
            event_df,
            x="Event Type",
            y="Count",
            color="Event Type",
            title="Unified Security Events",
        )

        st.plotly_chart(fig, use_container_width=True)
    else:
        empty_message()

    st.info(
        "Detection results indicate statistical anomalies "
        "and suspicious behavioural patterns. They do not "
        "independently confirm malicious intent or an attack."
    )


# --------------------------------------------------
# NETWORK TRAFFIC INTELLIGENCE
# --------------------------------------------------

elif page == "Network Traffic":

    st.header("Network Traffic Intelligence")

    st.markdown(
        "Explore protocols, destination ports, traffic volume "
        "and network flow behaviour."
    )

    if flows.empty:
        st.warning("No flow data available.")
    else:

        # Convert numeric columns safely
        numeric_columns = [
            "packet_count",
            "byte_count",
            "duration",
            "first_seen",
            "last_seen",
            "dst_port",
            "packets_per_second",
        ]

        for column in numeric_columns:
            flows[column] = pd.to_numeric(
                flows[column], errors="coerce"
            )

        # ------------------------------------------
        # TRAFFIC STATISTICS
        # ------------------------------------------

        total_packets = int(flows["packet_count"].sum())
        total_bytes = int(flows["byte_count"].sum())
        total_duration = flows["duration"].sum()
        average_packet_size = (
            total_bytes / total_packets if total_packets else 0
        )

        st.subheader("Traffic Statistics")

        show_metric_row([
            ("Total Flows", f"{len(flows):,}"),
            ("Total Packets", f"{total_packets:,}"),
            ("Total Data", f"{total_bytes / 1024:.2f} KB"),
            ("Average Packet Size", f"{average_packet_size:.2f} bytes"),
        ])

        st.divider()

        # ------------------------------------------
        # PROTOCOL DISTRIBUTION
        # ------------------------------------------

        st.subheader("Protocol Distribution")

        protocol_counts = (
            flows.groupby("protocol")["packet_count"]
            .sum()
            .reset_index()
            .sort_values("packet_count", ascending=False)
        )

        col1, col2 = st.columns(2)

        with col1:
            fig = px.pie(
                protocol_counts,
                names="protocol",
                values="packet_count",
                hole=0.5,
                title="Packet Distribution by Protocol",
            )

            st.plotly_chart(
                fig, use_container_width=True
            )

        with col2:
            fig = px.bar(
                protocol_counts,
                x="protocol",
                y="packet_count",
                color="protocol",
                title="Packets per Protocol",
            )

            st.plotly_chart(
                fig, use_container_width=True
            )

        st.divider()

        # ------------------------------------------
        # TOP DESTINATION PORTS
        # ------------------------------------------

        st.subheader("Top 10 Destination Ports")

        top_ports = (
            flows.groupby("dst_port")["packet_count"]
            .sum()
            .nlargest(10)
            .reset_index()
        )

        top_ports["dst_port"] = (
            top_ports["dst_port"].astype(str)
        )

        fig = px.bar(
            top_ports,
            x="dst_port",
            y="packet_count",
            color="packet_count",
            title="Most Active Destination Ports",
            labels={
                "dst_port": "Destination Port",
                "packet_count": "Packet Count",
            },
        )

        st.plotly_chart(
            fig, use_container_width=True
        )

        st.divider()

        # ------------------------------------------
        # NETWORK ACTIVITY TIMELINE
        # ------------------------------------------

        st.subheader("Network Activity Timeline")

        timeline = flows.dropna(
            subset=["first_seen"]
        ).copy()

        timeline["capture_time"] = pd.to_datetime(
            timeline["first_seen"],
            unit="s",
            utc=True,
        )

        timeline["time_bucket"] = (
            timeline["capture_time"].dt.floor("1s")
        )

        traffic_timeline = (
            timeline.groupby("time_bucket")
            .agg(
                packet_count=("packet_count", "sum"),
                byte_count=("byte_count", "sum"),
                flow_count=("flow_id", "count"),
            )
            .reset_index()
        )

        fig = px.line(
            traffic_timeline,
            x="time_bucket",
            y="packet_count",
            title="Packet Activity Over Capture Time",
            labels={
                "time_bucket": "Capture Time (UTC)",
                "packet_count": "Packets",
            },
        )

        st.plotly_chart(
            fig, use_container_width=True
        )

        # ------------------------------------------
        # FLOW DURATION
        # ------------------------------------------

        st.subheader("Flow Duration Distribution")

        duration_data = flows[
            flows["duration"].notna()
            & (flows["duration"] >= 0)
        ]

        fig = px.histogram(
            duration_data,
            x="duration",
            nbins=40,
            title="Distribution of Flow Durations",
            labels={
                "duration": "Duration (seconds)"
            },
        )

        st.plotly_chart(
            fig, use_container_width=True
        )

        # ------------------------------------------
        # RAW FLOW DATA
        # ------------------------------------------

        with st.expander("View complete flow dataset"):

            st.dataframe(
                flows,
                use_container_width=True,
                hide_index=True,
            )


# --------------------------------------------------
# EVENT INVESTIGATION
# --------------------------------------------------

elif page == "Event Investigation":

    st.header("Security Event Investigation")

    st.markdown(
        "Investigate individual security events and examine "
        "the network evidence associated with each event."
    )

    if events.empty:
        st.warning("No unified events are available.")
    else:

        investigation_events = events.reset_index(drop=True).copy()

        # Convert relevant columns to numeric values.
        for column in [
            "window_start",
            "window_seconds",
            "syn_packets",
            "syn_rate",
            "unique_destination_ports",
            "unique_destination_ips",
            "repeated_attempts",
            "anomalous_flow_count",
            "lowest_anomaly_score",
        ]:
            if column in investigation_events.columns:
                investigation_events[column] = pd.to_numeric(
                    investigation_events[column],
                    errors="coerce",
                )

        # ------------------------------------------
        # EVENT SELECTION
        # ------------------------------------------

        st.subheader("Select an Event")

        selected_index = st.selectbox(
            "Choose an event to investigate",
            options=investigation_events.index.tolist(),
            format_func=lambda index: (
                f"Event {index + 1} | "
                f"{investigation_events.loc[index, 'event_type']} | "
                f"{investigation_events.loc[index, 'source_ip']} | "
                f"{investigation_events.loc[index, 'scan_type']}"
            ),
        )

        event = investigation_events.loc[selected_index]

        source_ip = event["source_ip"]
        event_type = event["event_type"]

        window_start = float(event["window_start"])
        window_seconds = float(event["window_seconds"])
        window_end = window_start + window_seconds

        st.divider()

        # ------------------------------------------
        # EVENT OVERVIEW
        # ------------------------------------------

        st.subheader("Event Overview")

        col1, col2, col3 = st.columns(3)

        col1.metric("Event Type", event_type)
        col2.metric("Source IP", source_ip)
        col3.metric("Scan Classification", event["scan_type"])

        st.write("**Evidence:**", event["evidence"])

        st.write(
            f"**Capture window:** {window_start:.3f} "
            f"to {window_end:.3f} Unix timestamp"
        )

        st.divider()

        # ------------------------------------------
        # BEHAVIOURAL EVIDENCE
        # ------------------------------------------

        st.subheader("Behavioural Evidence")

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Initial SYN Packets",
            int(event["syn_packets"])
        )

        col2.metric(
            "SYN Rate",
            f"{event['syn_rate']:.0f}/sec"
        )

        col3.metric(
            "Unique Destination Ports",
            int(event["unique_destination_ports"])
        )

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Destination IPs",
            int(event["unique_destination_ips"])
        )

        col2.metric(
            "Repeated Attempts",
            int(event["repeated_attempts"])
        )

        col3.metric(
            "Overlapping Anomalous Flows",
            int(event["anomalous_flow_count"])
        )

        st.divider()

        # ------------------------------------------
        # MATCHED SCAN WINDOW
        # ------------------------------------------

        st.subheader("Original Behavioural Detector Record")

        if not scans.empty:

            scan_data = scans.copy()

            scan_data["window_start"] = pd.to_numeric(
                scan_data["window_start"],
                errors="coerce"
            )

            matched_scan = scan_data[
                (scan_data["source_ip"] == source_ip)
                & (
                    (scan_data["window_start"] - window_start).abs()
                    < 0.000001
                )
            ]

            if not matched_scan.empty:
                st.dataframe(
                    matched_scan,
                    use_container_width=True,
                    hide_index=True,
                )
            else:
                st.info("No matching original scan record found.")

        # ------------------------------------------
        # CORRELATED ANOMALOUS FLOWS
        # ------------------------------------------

        st.subheader("Correlated Anomalous Flows")

        matched_flows = pd.DataFrame()

        if not anomalies.empty:

            flow_data = anomalies.copy()

            flow_data["first_seen"] = pd.to_numeric(
                flow_data["first_seen"],
                errors="coerce"
            )

            flow_data["last_seen"] = pd.to_numeric(
                flow_data["last_seen"],
                errors="coerce"
            )

            flow_data["anomaly_score"] = pd.to_numeric(
                flow_data["anomaly_score"],
                errors="coerce"
            )

            matched_flows = flow_data[
                (flow_data["src_ip"] == source_ip)
                & (
                    flow_data["status"]
                    .astype(str)
                    .str.lower()
                    == "anomaly"
                )
                & (flow_data["first_seen"] <= window_end)
                & (flow_data["last_seen"] >= window_start)
            ].copy()

            st.metric(
                "Matched Anomalous Flows",
                len(matched_flows)
            )

            if not matched_flows.empty:

                display_columns = [
                    "flow_id",
                    "first_seen",
                    "last_seen",
                    "protocol",
                    "src_port",
                    "dst_port",
                    "packet_count",
                    "byte_count",
                    "anomaly_score",
                    "status",
                ]

                display_columns = [
                    column for column in display_columns
                    if column in matched_flows.columns
                ]

                st.dataframe(
                    matched_flows[display_columns].sort_values(
                        "anomaly_score"
                    ),
                    use_container_width=True,
                    hide_index=True,
                )

                st.caption(
                    "Flows are matched by source IP and inclusive "
                    "time-window overlap. A flow can overlap multiple "
                    "scan windows."
                )

                csv_data = matched_flows.to_csv(
                    index=False
                ).encode("utf-8")

                st.download_button(
                    "Download Correlated Flows",
                    data=csv_data,
                    file_name=f"cyberflow_event_{selected_index + 1}_flows.csv",
                    mime="text/csv",
                )

            else:
                st.info(
                    "No anomalous flows overlap this event's time window."
                )

        # ------------------------------------------
        # INVESTIGATION INTERPRETATION
        # ------------------------------------------

        st.divider()
        st.subheader("Investigation Interpretation")

        if event_type == "combined_evidence":

            st.warning(
                "Both behavioural scan detection and statistical "
                "flow anomaly detection provide evidence in this window."
            )

        elif event_type == "behavioural_scan_only":

            st.info(
                "The behavioural detector flagged this window, "
                "but no overlapping anomalous flow was found."
            )

        elif event_type == "flow_anomaly_only":

            st.info(
                "Statistically anomalous flows were identified, "
                "but they did not overlap a suspicious scan window."
            )

        st.caption(
            "These findings represent detection evidence, not "
            "independent confirmation of malicious activity."
        )
        
# --------------------------------------------------
# IP INVESTIGATION
# --------------------------------------------------


elif page == "IP Investigation":

    st.title("IP Investigation")
    st.caption("Investigate network activity and detection evidence associated with a source IP address.")

    # Build list of available source IPs
    available_ips = set(flows["src_ip"].dropna().astype(str))
    available_ips.update(anomalies["src_ip"].dropna().astype(str))
    available_ips.update(scans["source_ip"].dropna().astype(str))

    available_ips = sorted(available_ips)

    if not available_ips:
        st.warning("No source IP addresses found in the available data.")
    else:
        selected_ip = st.selectbox(
            "Select Source IP Address",
            available_ips
        )

        # Filter datasets for selected IP
        ip_flows = flows[flows["src_ip"].astype(str) == selected_ip].copy()
        ip_anomalies = anomalies[
            (anomalies["src_ip"].astype(str) == selected_ip) &
            (anomalies["status"] == "Anomaly")
        ].copy()
        ip_scans = scans[scans["source_ip"].astype(str) == selected_ip].copy()

        suspicious_scans = ip_scans[
            ip_scans["suspicious"].astype(str).str.lower().isin(["true", "1"])
        ]

        # Key metrics
        st.subheader("IP Activity Overview")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Flows", f"{len(ip_flows):,}")
        col2.metric("Anomalous Flows", f"{len(ip_anomalies):,}")
        col3.metric("Suspicious Scan Windows", f"{len(suspicious_scans):,}")
        col4.metric(
            "Anomaly Percentage",
            f"{(len(ip_anomalies) / len(ip_flows) * 100):.2f}%"
            if len(ip_flows) else "0%"
        )

        st.divider()

        # Threat assessment
        st.subheader("Threat Assessment")

        if len(ip_anomalies) > 0 and len(suspicious_scans) > 0:
            st.warning(
                "Multiple detection signals: statistical flow anomalies "
                "and suspicious behavioural activity were observed."
            )
        elif len(ip_anomalies) > 0:
            st.info("Flow anomalies detected. No suspicious scan windows were identified.")
        elif len(suspicious_scans) > 0:
            st.warning("Suspicious behavioural activity detected.")
        else:
            st.success("No suspicious activity detected by the current detectors.")

        st.caption(
            "This assessment is based on the available detection results. "
            "It does not independently confirm malicious intent."
        )

        st.divider()

        # Scan behaviour
        st.subheader("Behavioural Detection Evidence")

        if not ip_scans.empty:
            scan_metrics = [
                "syn_packets",
                "syn_rate",
                "unique_destination_ports",
                "unique_destination_ips",
                "repeated_attempts"
            ]

            existing_metrics = [
                col for col in scan_metrics if col in ip_scans.columns
            ]

            st.dataframe(
                ip_scans[
                    ["window_start", "scan_type", "suspicious"] +
                    existing_metrics
                ].sort_values("window_start", ascending=False),
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No behavioural detection records found for this IP.")

        st.divider()

        # Top destination ports
        st.subheader("Most Frequent Destination Ports")

        if not ip_flows.empty:
            top_ports = (
                ip_flows["dst_port"]
                .value_counts()
                .head(10)
                .reset_index()
            )
            top_ports.columns = ["Port", "Flow Count"]

            fig = px.bar(
                top_ports,
                x="Port",
                y="Flow Count",
                title="Top 10 Destination Ports by Flow Count"
            )
            st.plotly_chart(fig, use_container_width=True)

        st.caption(
            "Port values come from the flow records. Because flow endpoints "
            "are canonicalized, the recorded destination port may not always "
            "represent the original packet destination port."
        )

        st.divider()

        # Network activity timeline
        st.subheader("Network Activity Timeline")

        if not ip_flows.empty:
            timeline = ip_flows.copy()

            timeline["timestamp"] = pd.to_datetime(
                timeline["first_seen"],
                unit="s",
                utc=True
            )

            timeline["time_bucket"] = timeline["timestamp"].dt.floor("s")

            timeline_data = (
                timeline.groupby("time_bucket")
                .size()
                .reset_index(name="Flow Count")
            )

            fig = px.line(
                timeline_data,
                x="time_bucket",
                y="Flow Count",
                title="Flows Over Time"
            )
            st.plotly_chart(fig, use_container_width=True)

        st.divider()

        # Flow records
        st.subheader("All Flows from Selected IP")

        st.dataframe(
            ip_flows.sort_values("first_seen", ascending=False),
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download IP Flow Records",
            data=ip_flows.to_csv(index=False),
            file_name=f"{selected_ip}_flow_records.csv",
            mime="text/csv"
        )

# --------------------------------------------------
# PROTOCOL & SERVICE INTELLIGENCE
# --------------------------------------------------


elif page == "Protocol & Service Intelligence":

    st.title("Protocol & Service Intelligence")
    st.caption("Explore network protocols, endpoint ports and traffic patterns.")

    if flows.empty:
        st.warning("No flow records are available.")
    else:
        protocol_data = flows.copy()

        # Ensure numeric columns
        for col in ["packet_count", "byte_count", "src_port", "dst_port"]:
            protocol_data[col] = pd.to_numeric(
                protocol_data[col], errors="coerce"
            )

        protocol_data["protocol"] = (
            protocol_data["protocol"]
            .fillna("Unknown")
            .astype(str)
            .str.upper()
        )

        # 1. Protocol overview
        st.subheader("Protocol Distribution")

        protocol_summary = (
            protocol_data.groupby("protocol")
            .agg(
                flow_count=("flow_id", "count"),
                total_packets=("packet_count", "sum"),
                total_bytes=("byte_count", "sum")
            )
            .reset_index()
            .sort_values("flow_count", ascending=False)
        )

        col1, col2, col3 = st.columns(3)

        col1.metric("Protocols Observed", protocol_summary.shape[0])
        col2.metric("Total Packets", f"{protocol_summary['total_packets'].sum():,.0f}")
        col3.metric("Total Bytes", f"{protocol_summary['total_bytes'].sum():,.0f}")

        fig = px.pie(
            protocol_summary,
            names="protocol",
            values="flow_count",
            title="Network Flows by Protocol",
            hole=0.4
        )
        st.plotly_chart(fig, use_container_width=True)

        st.dataframe(
            protocol_summary,
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        # 2. Service port classification
        st.subheader("Service Port Intelligence")

        service_ports = {
            20: "FTP Data",
            21: "FTP Control",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            67: "DHCP Server",
            68: "DHCP Client",
            80: "HTTP",
            110: "POP3",
            123: "NTP",
            143: "IMAP",
            161: "SNMP",
            389: "LDAP",
            443: "HTTPS",
            445: "SMB",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            8080: "HTTP Alternate",
            8443: "HTTPS Alternate"
        }

        port_data = (
            protocol_data["dst_port"]
            .dropna()
            .astype(int)
            .value_counts()
            .head(15)
            .reset_index()
        )

        port_data.columns = ["Port", "Flow Count"]

        port_data["Service"] = port_data["Port"].map(
            service_ports
        ).fillna("Unknown / Other")

        port_data["Port Type"] = port_data["Port"].apply(
            lambda p: (
                "Well-known" if 0 <= p <= 1023
                else "Registered" if p <= 49151
                else "Dynamic / Private"
            )
        )

        fig = px.bar(
            port_data,
            x="Port",
            y="Flow Count",
            color="Service",
            hover_data=["Port Type"],
            title="Top 15 Observed Endpoint Ports"
        )
        st.plotly_chart(fig, use_container_width=True)

        st.dataframe(
            port_data,
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        # 3. Protocol-wise traffic volume
        st.subheader("Protocol-wise Traffic Volume")

        traffic_summary = protocol_summary.melt(
            id_vars="protocol",
            value_vars=["total_packets", "total_bytes"],
            var_name="Metric",
            value_name="Volume"
        )

        fig = px.bar(
            traffic_summary,
            x="protocol",
            y="Volume",
            color="Metric",
            barmode="group",
            title="Packets and Bytes by Protocol"
        )
        st.plotly_chart(fig, use_container_width=True)

        st.divider()

        # 4. TCP and UDP port activity
        st.subheader("TCP / UDP Endpoint Port Activity")

        transport_data = protocol_data[
            protocol_data["protocol"].isin(["TCP", "UDP"])
        ].copy()

        if not transport_data.empty:
            transport_summary = (
                transport_data.groupby(["protocol", "dst_port"])
                .agg(
                    flow_count=("flow_id", "count"),
                    packet_count=("packet_count", "sum"),
                    byte_count=("byte_count", "sum")
                )
                .reset_index()
                .sort_values("flow_count", ascending=False)
                .head(20)
            )

            fig = px.bar(
                transport_summary,
                x="dst_port",
                y="flow_count",
                color="protocol",
                hover_data=["packet_count", "byte_count"],
                barmode="group",
                title="Top TCP / UDP Endpoint Ports"
            )
            st.plotly_chart(fig, use_container_width=True)

            st.dataframe(
                transport_summary,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No TCP or UDP flows found.")

        st.caption(
            "Important: FlowGenerator canonicalizes endpoint pairs. "
            "Therefore, src_port and dst_port represent normalized flow "
            "endpoints and cannot always identify the original packet "
            "destination or the actual service. Port labels are "
            "conventional associations, not proof of the application protocol."
        )

# --------------------------------------------------
# SUSPICIOUS PORT & CONNECTION ANALYSIS
# --------------------------------------------------


elif page == "Suspicious Port & Connection Analysis":

    st.title("Suspicious Port & Connection Analysis")
    st.caption("Investigate port scanning patterns and unusual TCP connection behaviour.")

    if flows.empty or scans.empty:
        st.warning("Flow or behavioural detection data is unavailable.")
    else:
        # Prepare data
        flow_data = flows.copy()
        scan_data = scans.copy()

        for col in ["src_port", "dst_port", "tcp_syn_count", "tcp_rst_count",
                    "packet_count", "byte_count"]:
            if col in flow_data.columns:
                flow_data[col] = pd.to_numeric(
                    flow_data[col], errors="coerce"
                )

        for col in ["syn_packets", "syn_rate", "rst_packets",
                    "unique_destination_ports", "unique_destination_ips",
                    "repeated_attempts"]:
            if col in scan_data.columns:
                scan_data[col] = pd.to_numeric(
                    scan_data[col], errors="coerce"
                )

        scan_data["suspicious"] = (
            scan_data["suspicious"].astype(str).str.lower()
            .isin(["true", "1"])
        )

        # 1. Overview
        st.subheader("Connection Analysis Overview")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Flows", f"{len(flow_data):,}")
        col2.metric("TCP Flows", f"{(flow_data['protocol'] == 'TCP').sum():,}")
        col3.metric("Suspicious Windows", f"{scan_data['suspicious'].sum():,}")
        col4.metric(
            "Maximum SYN Rate",
            f"{scan_data['syn_rate'].max():.0f}/sec"
            if scan_data["syn_rate"].notna().any() else "0/sec"
        )

        st.divider()

        # 2. Scan classification
        st.subheader("Port Scan Classification")

        classification = (
            scan_data.groupby(["scan_type", "suspicious"])
            .size()
            .reset_index(name="Window Count")
        )

        fig = px.bar(
            classification,
            x="scan_type",
            y="Window Count",
            color="suspicious",
            barmode="group",
            title="Behavioural Classification by Window"
        )
        st.plotly_chart(fig, use_container_width=True)

        st.divider()

        # 3. SYN and RST activity
        st.subheader("SYN / RST Connection Behaviour")

        syn_rst = scan_data.groupby("source_ip").agg(
            total_syn=("syn_packets", "sum"),
            total_rst=("rst_packets", "sum"),
            max_syn_rate=("syn_rate", "max")
        ).reset_index()

        fig = px.bar(
            syn_rst,
            x="source_ip",
            y=["total_syn", "total_rst"],
            barmode="group",
            title="SYN and RST Packets by Source IP"
        )
        st.plotly_chart(fig, use_container_width=True)

        st.dataframe(
            syn_rst,
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        # 4. Port scan heatmap
        st.subheader("Source IP vs Destination Port Activity")

        if "dst_port" in flow_data.columns:
            heatmap_data = flow_data[
                (flow_data["protocol"] == "TCP") &
                flow_data["dst_port"].notna()
            ].copy()

            heatmap_data["dst_port"] = heatmap_data["dst_port"].astype(int)

            top_sources = (
                heatmap_data["src_ip"]
                .value_counts()
                .head(10)
                .index
            )

            heatmap_data = heatmap_data[
                heatmap_data["src_ip"].isin(top_sources)
            ]

            port_counts = (
                heatmap_data.groupby(["src_ip", "dst_port"])
                .size()
                .reset_index(name="flow_count")
            )

            if not port_counts.empty:
                heatmap_matrix = port_counts.pivot(
                    index="src_ip",
                    columns="dst_port",
                    values="flow_count"
                ).fillna(0)

                fig = px.imshow(
                    heatmap_matrix,
                    aspect="auto",
                    color_continuous_scale="Reds",
                    labels={
                        "x": "Normalized Destination Port",
                        "y": "Source IP",
                        "color": "Flow Count"
                    },
                    title="Flow Activity Heatmap"
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No TCP port activity available.")
        
        st.caption(
            "The heatmap uses normalized flow endpoint ports, not necessarily "
            "the original packet destination ports. Use packet-level evidence "
            "for definitive port-scan interpretation."
        )

        st.divider()

        # 5. Repeated connection attempts
        st.subheader("Repeated Connection Attempts")

        repeated = scan_data[
            scan_data["repeated_attempts"].fillna(0) > 0
        ].sort_values("repeated_attempts", ascending=False)

        if not repeated.empty:
            fig = px.scatter(
                repeated,
                x="syn_rate",
                y="repeated_attempts",
                size="syn_packets",
                color="scan_type",
                hover_data=["source_ip", "unique_destination_ports"],
                title="SYN Rate vs Repeated Attempts"
            )
            st.plotly_chart(fig, use_container_width=True)

            st.dataframe(
                repeated,
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No repeated connection attempts recorded.")

        st.divider()

        # 6. Suspicious windows table
        st.subheader("Suspicious Connection Windows")

        suspicious_records = scan_data[
            scan_data["suspicious"]
        ].sort_values("syn_rate", ascending=False)

        st.dataframe(
            suspicious_records,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download Suspicious Connection Records",
            data=suspicious_records.to_csv(index=False),
            file_name="suspicious_connection_records.csv",
            mime="text/csv"
        )


# --------------------------------------------------
# ANOMALY DETECTION
# --------------------------------------------------

elif page == "Anomaly Detection":

    st.header("Machine Learning Anomaly Detection")

    st.markdown(
        "Isolation Forest identifies network flows "
        "that differ from the observed traffic patterns."
    )

    if anomalies.empty:
        empty_message()

    else:
        if "status" in anomalies.columns:

            status_filter = st.multiselect(
                "Filter by flow status",
                options=sorted(
                    anomalies["status"].dropna().unique()
                ),
                default=sorted(
                    anomalies["status"].dropna().unique()
                ),
            )

            filtered = anomalies[
                anomalies["status"].isin(status_filter)
            ]

        else:
            filtered = anomalies.copy()

        st.metric(
            "Displayed Flows",
            f"{len(filtered):,}"
        )

        if "anomaly_score" in filtered.columns:

            score_data = filtered.copy()
            score_data["anomaly_score"] = pd.to_numeric(
                score_data["anomaly_score"],
                errors="coerce"
            )

            fig = px.histogram(
                score_data,
                x="anomaly_score",
                color="status" if "status" in score_data.columns else None,
                nbins=40,
                title="Distribution of Anomaly Scores",
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        if "src_ip" in filtered.columns:

            ip_counts = (
                filtered["src_ip"]
                .value_counts()
                .reset_index()
            )

            ip_counts.columns = ["Source IP", "Flow Count"]

            fig = px.bar(
                ip_counts,
                x="Source IP",
                y="Flow Count",
                title="Flows by Source IP",
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        st.subheader("Flow Results")

        st.dataframe(
            filtered,
            use_container_width=True,
            hide_index=True,
        )


# --------------------------------------------------
# BEHAVIOURAL DETECTION
# --------------------------------------------------

elif page == "Behavioural Detection":

    st.header("Behavioural Scan Detection")

    if scans.empty:
        empty_message()

    else:

        suspicious = scans[
            scans["suspicious"]
            .astype(str)
            .str.lower()
            .eq("true")
        ].copy()

        show_metric_row([
            ("Analysis Windows", len(scans)),
            ("Suspicious Windows", len(suspicious)),
            (
                "Normal / Non-suspicious",
                len(scans) - len(suspicious)
            ),
        ])

        st.subheader("Scan Classification")

        classification = (
            scans["scan_type"]
            .value_counts()
            .reset_index()
        )

        classification.columns = [
            "Scan Type", "Window Count"
        ]

        fig = px.bar(
            classification,
            x="Scan Type",
            y="Window Count",
            color="Scan Type",
            title="Behavioural Classification",
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

        st.subheader("SYN Traffic Rate")

        if not suspicious.empty:

            fig = px.line(
                suspicious,
                x="window_start",
                y="syn_rate",
                color="source_ip",
                markers=True,
                title="SYN Packets per Second in Suspicious Windows",
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        st.subheader("Destination Port Diversity")

        if not suspicious.empty:

            fig = px.scatter(
                suspicious,
                x="window_start",
                y="unique_destination_ports",
                size="syn_packets",
                color="scan_type",
                hover_data=[
                    "source_ip",
                    "syn_rate",
                    "repeated_attempts",
                ],
                title="Unique Destination Ports per Suspicious Window",
            )

            st.plotly_chart(
                fig,
                use_container_width=True
            )

        st.subheader("Suspicious Scan Windows")

        st.dataframe(
            suspicious,
            use_container_width=True,
            hide_index=True,
        )


# --------------------------------------------------
# UNIFIED ANALYSIS
# --------------------------------------------------

elif page == "Unified Analysis":

    st.header("Unified Security Analysis")

    st.markdown(
        "This section combines machine-learning anomalies "
        "with behavioural scan evidence."
    )

    if events.empty:
        empty_message()

    else:

        event_types = sorted(
            events["event_type"].dropna().unique()
        )

        selected_types = st.multiselect(
            "Filter event categories",
            event_types,
            default=event_types,
        )

        filtered = events[
            events["event_type"].isin(selected_types)
        ].copy()

        st.metric(
            "Displayed Unified Events",
            f"{len(filtered):,}"
        )

        event_counts = (
            filtered["event_type"]
            .value_counts()
            .reset_index()
        )

        event_counts.columns = ["Event Type", "Count"]

        fig = px.bar(
            event_counts,
            x="Event Type",
            y="Count",
            color="Event Type",
            title="Unified Event Categories",
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

        st.subheader("Event Records")

        st.dataframe(
            filtered,
            use_container_width=True,
            hide_index=True,
        )

        csv_data = filtered.to_csv(index=False).encode("utf-8")

        st.download_button(
            "Download Filtered Events CSV",
            data=csv_data,
            file_name="cyberflow_filtered_events.csv",
            mime="text/csv",
        )


# --------------------------------------------------
# SOURCE IP INTELLIGENCE
# --------------------------------------------------

elif page == "Source IP Intelligence":

    st.header("Source IP Intelligence")

    if source_summary.empty:
        empty_message()

    else:

        st.subheader("Source Activity Profile")

        st.dataframe(
            source_summary,
            use_container_width=True,
            hide_index=True,
        )

        for _, row in source_summary.iterrows():

            st.divider()

            st.subheader(
                f"Source IP: {row['source_ip']}"
            )

            show_metric_row([
                (
                    "Total Flows",
                    f"{int(row['total_flows']):,}"
                ),
                (
                    "Anomalous Flows",
                    f"{int(row['anomalous_flows']):,}"
                ),
                (
                    "Suspicious Scan Windows",
                    f"{int(row['suspicious_scan_windows']):,}"
                ),
                (
                    "Correlated Flows",
                    f"{int(row['correlated_anomalous_flows']):,}"
                ),
            ])

            st.write(
                "**Assessment:**",
                row["assessment"]
            )

            st.write(
                "**Scan classifications:**",
                row["scan_types"]
            )

            st.write(
                "**Maximum SYN rate:**",
                row["max_syn_rate"],
                "packets/sec"
            )

            st.write(
                "**Maximum unique destination ports:**",
                row["max_unique_destination_ports"]
            )

# --------------------------------------------------
# PCAP UPLOAD & ANALYSIS
# --------------------------------------------------

elif page == "PCAP Upload & Analysis":

    st.title("PCAP Upload & Analysis")
    st.write(
        "Upload a network packet capture to extract packets, "
        "generate flows, detect anomalies, and identify suspicious behaviour."
    )

    st.info(
        "Supported formats: .pcap, .pcapng, .cap | Maximum file size: 200 MB"
    )

    uploaded_file = st.file_uploader(
        "Choose a network capture file",
        type=["pcap", "pcapng", "cap"],
        key="pcap_upload"
    )

    if "pcap_pipeline_result" not in st.session_state:
        st.session_state.pcap_pipeline_result = None

    if st.button(
        "Run CyberFlow Analysis",
        type="primary",
        disabled=uploaded_file is None
    ):

        try:
            with st.spinner(
                "Analysing PCAP... This may take some time."
            ):
                result = run_pcap_pipeline(uploaded_file)

            st.session_state.pcap_pipeline_result = result
            add_analysis_record(result)
            st.session_state.active_dataset_id = result["capture_id"]
            st.session_state["active_dataset_selector"] = result["capture_id"]
            st.success("PCAP analysis completed successfully!")
            st.rerun()

        except Exception as error:
            st.error(f"Analysis failed: {error}")

    result = st.session_state.pcap_pipeline_result
    st.divider()
    st.subheader("PCAP Analysis History")

    history = load_history()

    if history:
        history_df = pd.DataFrame(history)

        history_df["timestamp_parsed"] = pd.to_datetime(
        history_df["timestamp"],
        format="mixed",
        errors="coerce",
        utc=True
        )
        
        history_df = history_df.sort_values(
            "timestamp_parsed",
            ascending=False
        )
        
        history_df["timestamp"] = (
            history_df["timestamp_parsed"]
            .dt.strftime("%d-%m-%Y %I:%M:%S %p")
            .fillna("Unknown")
        )
        
        history_df = history_df.drop(columns=["timestamp_parsed"])
            

        st.metric("Total PCAP Analyses", len(history_df))

        st.dataframe(
            history_df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No previous PCAP analyses found.")
    if result is not None:

        st.divider()
        st.subheader("Analysis Summary")

        col1, col2, col3 = st.columns(3)

        col1.metric("Packets Extracted", result["packet_count"])
        col2.metric("Generated Flows", result["flow_count"])
        col3.metric("ML Anomalies", result["anomaly_count"])

        col4, col5, col6 = st.columns(3)

        col4.metric(
            "Suspicious Windows",
            result["suspicious_windows"]
        )
        col5.metric(
            "Correlated Anomalous Flows",
            result["correlated_anomalous_flows"]
        )
        col6.metric(
            "TShark Version",
            result["tshark_version"].split("(")[0]
        )

        st.caption(f"Capture ID: {result['capture_id']}")

        st.warning(
            "Detected anomalies and suspicious patterns are indicators "
            "for investigation, not proof of malicious activity."
        )

        st.divider()
        st.subheader("Machine Learning — Anomaly Score Distribution")

        anomaly_file = Path(result["result_dir"]) / "anomaly_results.csv"

        if anomaly_file.exists():

            anomaly_df = pd.read_csv(anomaly_file)

            if not anomaly_df.empty and "anomaly_score" in anomaly_df.columns:

                if "status" in anomaly_df.columns:

                    fig = px.histogram(
                        anomaly_df,
                        x="anomaly_score",
                        color="status",
                        nbins=50,
                        barmode="overlay",
                        opacity=0.75,
                        title="Distribution of Isolation Forest Scores",
                        labels={
                            "anomaly_score": "Anomaly Score",
                            "status": "Detection Status"
                        },
                        color_discrete_map={
                            "Normal": "#3498db",
                            "Anomaly": "#e74c3c"
                        }
                    )

                    fig.update_layout(
                        xaxis_title="Anomaly Score (lower = more unusual)",
                        yaxis_title="Number of Flows",
                        legend_title="Flow Classification"
                    )

                    st.plotly_chart(
                        fig,
                        use_container_width=True
                    )

                    st.caption(
                        "More negative scores indicate more unusual flows. "
                        "These are model classifications, not confirmed attacks."
                    )

                else:
                    st.warning("Status column is missing from anomaly results.")

            else:
                st.info("No anomaly score data available.")

        else:
            st.warning("Anomaly results CSV was not found.")

        st.divider()
        st.subheader("Flow Endpoint Port Intelligence")

        flow_file = Path(result["result_dir"]) / "flows.csv"

        if flow_file.exists():

            port_df = pd.read_csv(flow_file)

            if not port_df.empty and "dst_port" in port_df.columns:

                port_df["dst_port"] = pd.to_numeric(
                    port_df["dst_port"],
                    errors="coerce"
                )

                port_df = port_df.dropna(subset=["dst_port"])

                port_summary = (
                    port_df.groupby("dst_port")
                    .agg(
                        flow_count=("flow_id", "count"),
                        packet_count=("packet_count", "sum")
                    )
                    .reset_index()
                    .sort_values(
                        "flow_count",
                        ascending=False
                    )
                    .head(15)
                )

                fig = px.bar(
                    port_summary,
                    x="dst_port",
                    y="flow_count",
                    hover_data=["packet_count"],
                    title="Top 15 Flow Endpoint Ports by Flow Count",
                    labels={
                        "dst_port": "Flow Endpoint Port",
                        "flow_count": "Number of Flows",
                        "packet_count": "Number of Packets"
                    }
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

                st.dataframe(
                    port_summary,
                    use_container_width=True,
                    hide_index=True
                )

                st.caption(
                    "Ports are derived from canonicalised flow endpoint "
                    "records. They should not be interpreted as guaranteed "
                    "original packet destination ports."
                )

            else:
                st.info("No flow endpoint port data is available.")

        else:
            st.warning("Flow CSV was not found.")

        st.divider()
        st.subheader("Behavioural Detection Results")

        if not result["behavioral_results"].empty:
            st.dataframe(
                result["behavioral_results"],
                use_container_width=True
            )
        else:
            st.info("No behavioural detection records found.")

        st.divider()
        st.subheader("Behavioural Scan Activity Timeline")

        behavioral_df = result["behavioral_results"].copy()

        if not behavioral_df.empty:

            required_columns = [
                "window_start",
                "syn_rate",
                "scan_type",
                "suspicious"
            ]

            if all(
                column in behavioral_df.columns
                for column in required_columns
            ):

                behavioral_df["window_time"] = pd.to_datetime(
                    behavioral_df["window_start"],
                    unit="s",
                    errors="coerce"
                )

                behavioral_df = behavioral_df.dropna(
                    subset=["window_time", "syn_rate"]
                ).sort_values("window_time")

                behavioral_df["detection_status"] = (
                    behavioral_df["suspicious"]
                    .astype(str)
                    .str.lower()
                    .map({
                        "true": "Suspicious",
                        "false": "Not Suspicious"
                    })
                )

                fig = px.scatter(
                    behavioral_df,
                    x="window_time",
                    y="syn_rate",
                    color="scan_type",
                    symbol="detection_status",
                    hover_data=[
                        "source_ip",
                        "tcp_packets",
                        "syn_packets",
                        "unique_destination_ports",
                        "unique_destination_ips",
                        "repeated_attempts",
                        "suspicious"
                    ],
                    title="TCP SYN Activity Across Analysis Windows",
                    labels={
                        "window_time": "Capture Time",
                        "syn_rate": "Initial SYN Packets per Second",
                        "scan_type": "Detection Classification",
                        "detection_status": "Detection Status"
                    }
                )

                fig.update_layout(
                    xaxis_title="Capture Time",
                    yaxis_title="SYN Packets per Second",
                    legend_title="Detection Type"
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

                suspicious_count = int(
                    behavioral_df["suspicious"].astype(bool).sum()
                )

                st.caption(
                    f"Displaying {len(behavioral_df)} analysis windows, "
                    f"including {suspicious_count} suspicious windows. "
                    "Each point represents one analysis window."
                )

            else:
                st.warning(
                    "Required behavioural detection columns are missing."
                )

        else:
            st.info("No behavioural activity data is available.")

        st.divider()
        st.subheader("Source IP Intelligence")

        unified_file = (
            Path(result["result_dir"]) / "unified_results.csv"
        )

        if unified_file.exists():

            unified_df = pd.read_csv(unified_file)

            if not unified_df.empty and "src_ip" in unified_df.columns:

                source_stats = (
                    unified_df.groupby("src_ip")
                    .agg(
                        total_flows=("flow_id", "count"),
                        anomalous_flows=(
                            "status",
                            lambda x: (x == "Anomaly").sum()
                        ),
                        flows_in_suspicious_windows=(
                            "correlated_scan",
                            lambda x: x.astype(str).str.lower().eq("true").sum()
                        ),
                        combined_evidence=(
                            "combined_status",
                            lambda x: (x == "combined_evidence").sum()
                        )
                    )
                    .reset_index()
                    .sort_values(
                        "anomalous_flows",
                        ascending=False
                    )
                )

                st.dataframe(
                    source_stats,
                    use_container_width=True,
                    hide_index=True
                )

                fig = px.bar(
                    source_stats,
                    x="src_ip",
                    y=[
                        "anomalous_flows",
                        "combined_evidence"
                    ],
                    barmode="group",
                    title="Source IP — Anomaly and Combined Evidence",
                    labels={
                        "src_ip": "Source IP Address",
                        "value": "Number of Flows",
                        "variable": "Detection Category"
                    }
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

            else:
                st.info("No source IP information available.")

        else:
            st.warning("Unified results file not found.")

        st.divider()
        st.subheader("Protocol Intelligence")

        protocol_file = (
            Path(result["result_dir"]) / "flows.csv"
        )

        if protocol_file.exists():
            protocol_df = pd.read_csv(protocol_file)

            if not protocol_df.empty and "protocol" in protocol_df.columns:
                protocol_counts = (
                    protocol_df["protocol"]
                    .value_counts()
                    .rename_axis("Protocol")
                    .reset_index(name="Flow Count")
                )

                col1, col2 = st.columns(2)

                with col1:
                    st.metric(
                        "Protocols Detected",
                        protocol_df["protocol"].nunique()
                    )

                with col2:
                    st.metric(
                        "Total Flows",
                        len(protocol_df)
                    )

                fig = px.pie(
                    protocol_counts,
                    names="Protocol",
                    values="Flow Count",
                    title="Network Protocol Distribution",
                    hole=0.45
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

                st.dataframe(
                    protocol_counts,
                    use_container_width=True,
                    hide_index=True
                )
            else:
                st.info("No protocol information available.")
        else:
            st.warning("Flow results file not found.")

            
        st.divider()
        st.subheader("Suspicious Port Intelligence")

        port_file = Path(result["result_dir"]) / "flows.csv"

        if port_file.exists():
            port_df = pd.read_csv(port_file)

            if not port_df.empty and "dst_port" in port_df.columns:

                port_stats = (
                    port_df.groupby("dst_port")
                    .agg(
                        flow_count=("flow_id", "count"),
                        packet_count=("packet_count", "sum")
                    )
                    .reset_index()
                    .sort_values("flow_count", ascending=False)
                    .head(15)
                )

                col1, col2 = st.columns(2)

                with col1:
                    st.metric(
                        "Unique Endpoint Ports",
                        port_df["dst_port"].nunique()
                    )

                with col2:
                    st.metric(
                        "Total Flows",
                        len(port_df)
                    )

                fig = px.bar(
                    port_stats,
                    x="dst_port",
                    y="flow_count",
                    hover_data=["packet_count"],
                    title="Top 15 Flow Endpoint Ports",
                    labels={
                        "dst_port": "Flow Endpoint Port",
                        "flow_count": "Number of Flows"
                    },
                    text="flow_count"
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

                st.dataframe(
                    port_stats,
                    use_container_width=True,
                    hide_index=True
                )

                st.caption(
                    "These are canonicalized flow endpoint ports. "
                    "They are not guaranteed to represent original "
                    "packet destination ports or confirmed malicious ports."
                )

            else:
                st.info("No port information available.")
        else:
            st.warning("Flow results file not found.")
        st.divider()
        st.subheader("Unified Detection Breakdown")

        unified_file = (
            Path(result["result_dir"]) / "unified_results.csv"
        )

        if unified_file.exists():
            unified_df = pd.read_csv(unified_file)

            if (
                not unified_df.empty
                and "combined_status" in unified_df.columns
            ):
                status_counts = (
                    unified_df["combined_status"]
                    .value_counts()
                    .rename_axis("Detection Category")
                    .reset_index(name="Flow Count")
                )

                fig = px.bar(
                    status_counts,
                    x="Detection Category",
                    y="Flow Count",
                    color="Detection Category",
                    title="Distribution of Unified Detection Categories",
                    text="Flow Count"
                )

                fig.update_layout(
                    showlegend=False,
                    xaxis_title="Detection Category",
                    yaxis_title="Number of Flows"
                )

                st.plotly_chart(
                    fig,
                    use_container_width=True
                )

                st.dataframe(
                    status_counts,
                    use_container_width=True,
                    hide_index=True
                )
            else:
                st.info("No unified detection results available.")
        else:
            st.warning("Unified results file not found.")


        st.divider()
        st.subheader("Unified Detection Results")

        if not result["unified_results"].empty:
            st.dataframe(
                result["unified_results"],
                use_container_width=True
            )
        else:
            st.info("No unified detection records found.")

        st.divider()
        st.subheader("Download Analysis Reports")

        result_dir = Path(result["result_dir"])

        for filename in [
            "flows.csv",
            "features.csv",
            "anomaly_results.csv",
            "behavioral_results.csv",
            "unified_results.csv"
        ]:

            report_path = result_dir / filename

            if report_path.exists():
                with open(report_path, "rb") as report:
                    st.download_button(
                        label=f"Download {filename}",
                        data=report.read(),
                        file_name=filename,
                        mime="text/csv",
                        key=f"download_{filename}"
                    )


# --------------------------------------------------
# PCAP COMPARISON
# --------------------------------------------------

elif page == "PCAP Comparison":

    st.title("PCAP Comparison")

    st.write(
        "Compare two network captures to identify differences "
        "in traffic volume, anomalies, protocols, and endpoint ports."
    )

    st.info(
        "Upload two PCAP files. CyberFlow will analyse each "
        "capture independently before comparing the results."
    )

    col_a, col_b = st.columns(2)

    with col_a:
        st.subheader("Capture A")
        capture_a_file = st.file_uploader(
            "Upload first PCAP",
            type=["pcap", "pcapng", "cap"],
            key="comparison_capture_a"
        )

    with col_b:
        st.subheader("Capture B")
        capture_b_file = st.file_uploader(
            "Upload second PCAP",
            type=["pcap", "pcapng", "cap"],
            key="comparison_capture_b"
        )

    if st.button(
        "Compare PCAP Files",
        type="primary",
        disabled=(
            capture_a_file is None
            or capture_b_file is None
        )
    ):

        try:
            with st.spinner("Analysing both PCAP files..."):

                capture_a, cache_hit_a = run_or_reuse_analysis(capture_a_file)
                capture_b, cache_hit_b = run_or_reuse_analysis(capture_b_file)

                if cache_hit_a:
                    st.info("Capture A: Reused cached analysis.")
                else:
                    st.success("Capture A: Newly analysed.")

                if cache_hit_b:
                    st.info("Capture B: Reused cached analysis.")
                else:
                    st.success("Capture B: Newly analysed.")
                add_analysis_record(capture_a)
                add_analysis_record(capture_b)

                comparison_metrics = compare_capture_metrics(
                    capture_a,
                    capture_b
                )

                protocol_comparison = compare_protocol_distribution(
                    capture_a,
                    capture_b
                )

                port_comparison = compare_top_ports(
                    capture_a,
                    capture_b
                )

            st.session_state["pcap_comparison"] = {
                "capture_a": capture_a,
                "capture_b": capture_b,
                "metrics": comparison_metrics,
                "protocols": protocol_comparison,
                "ports": port_comparison
            }

            st.success("PCAP comparison completed successfully!")

        except Exception as error:
            st.error(f"Comparison failed: {error}")

    comparison = st.session_state.get("pcap_comparison")

    if comparison is not None:

        capture_a = comparison["capture_a"]
        capture_b = comparison["capture_b"]

        st.divider()
        st.subheader("Capture Overview")

        col1, col2 = st.columns(2)

        with col1:
            st.markdown("**Capture A**")
            st.write(capture_a["capture_id"])
            st.metric("Packets", capture_a["packet_count"])
            st.metric("Flows", capture_a["flow_count"])
            st.metric("ML Anomalies", capture_a["anomaly_count"])

        with col2:
            st.markdown("**Capture B**")
            st.write(capture_b["capture_id"])
            st.metric("Packets", capture_b["packet_count"])
            st.metric("Flows", capture_b["flow_count"])
            st.metric("ML Anomalies", capture_b["anomaly_count"])

        st.divider()
        st.subheader("Detection Metrics Comparison")

        metrics_df = comparison["metrics"]

        st.dataframe(
            metrics_df,
            use_container_width=True,
            hide_index=True
        )

        fig = px.bar(
            metrics_df,
            x="Metric",
            y=["Capture A", "Capture B"],
            barmode="group",
            title="Capture A vs Capture B"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

        st.divider()
        st.subheader("Protocol Distribution Comparison")

        protocol_df = comparison["protocols"]

        st.dataframe(
            protocol_df,
            use_container_width=True,
            hide_index=True
        )

        st.divider()
        st.subheader("Flow Endpoint Port Comparison")

        port_df = comparison["ports"]

        st.dataframe(
            port_df,
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            "Port comparison uses canonicalized flow endpoint ports. "
            "These are not guaranteed to be original packet destination ports."
        )

# --------------------------------------------------
# BIG DATA ANALYTICS
# --------------------------------------------------



elif page == "Big Data Analytics":

    st.title("Big Data Analytics — Network Flow Aggregation")
    st.write(
        "Explore scalable-style aggregations over the currently selected "
        "capture's flow records."
    )
    st.info(f"Active dataset: {active_dataset_label}")

    if flows.empty:
        st.warning("No flow records are available for this dataset.")
    else:
        analytics_df = flows.copy()
        for column in ["packet_count", "byte_count", "src_port", "dst_port"]:
            if column in analytics_df.columns:
                analytics_df[column] = pd.to_numeric(
                    analytics_df[column], errors="coerce"
                )

        protocol_df = (
            analytics_df.groupby("protocol", dropna=False)
            .agg(
                flow_count=("flow_id", "count"),
                total_packets=("packet_count", "sum"),
                total_bytes=("byte_count", "sum"),
            )
            .reset_index()
            .sort_values("flow_count", ascending=False)
        )

        source_df = (
            analytics_df.groupby("src_ip", dropna=False)
            .agg(
                flow_count=("flow_id", "count"),
                total_packets=("packet_count", "sum"),
                total_bytes=("byte_count", "sum"),
            )
            .reset_index()
            .sort_values("flow_count", ascending=False)
            .head(100)
        )

        port_df = (
            analytics_df.groupby("dst_port", dropna=False)
            .agg(
                flow_count=("flow_id", "count"),
                total_packets=("packet_count", "sum"),
                total_bytes=("byte_count", "sum"),
            )
            .reset_index()
            .sort_values("flow_count", ascending=False)
            .head(100)
        )

        top_flows_df = analytics_df.sort_values(
            "packet_count", ascending=False
        ).head(10)

        total_flows = len(analytics_df)
        total_packets = int(analytics_df["packet_count"].fillna(0).sum())
        total_bytes = int(analytics_df["byte_count"].fillna(0).sum())

        col1, col2, col3 = st.columns(3)
        col1.metric("Total Flows Processed", f"{total_flows:,}")
        col2.metric("Total Packets", f"{total_packets:,}")
        col3.metric("Total Bytes", f"{total_bytes:,}")

        st.divider()
        st.subheader("1. Protocol Distribution")
        col1, col2 = st.columns(2)
        with col1:
            st.dataframe(protocol_df, use_container_width=True, hide_index=True)
        with col2:
            fig = px.pie(
                protocol_df,
                names="protocol",
                values="flow_count",
                title="Network Flows by Protocol",
            )
            st.plotly_chart(fig, use_container_width=True)

        st.divider()
        st.subheader("2. Source IP Traffic Aggregation")
        st.dataframe(source_df, use_container_width=True, hide_index=True)

        st.divider()
        st.subheader("3. Top Destination / Endpoint Ports")
        fig = px.bar(
            port_df.head(15),
            x="dst_port",
            y="flow_count",
            title="Top 15 Flow Endpoint Ports",
        )
        st.plotly_chart(fig, use_container_width=True)
        st.dataframe(port_df.head(15), use_container_width=True, hide_index=True)

        st.divider()
        st.subheader("4. Top 10 Network Flows")
        st.dataframe(top_flows_df, use_container_width=True, hide_index=True)

        st.caption(
            "These aggregations are calculated from the active capture's "
            "flow records. Endpoint ports are canonicalized by the flow generator."
        )


# --------------------------------------------------
# LIVE PACKET CAPTURE
# --------------------------------------------------

elif page == "Live Capture":

    st.title("Live Network Packet Capture")

    st.write(
        "Capture live network traffic from your laptop's Wi-Fi interface "
        "and analyse the saved PCAP using the CyberFlow detection pipeline."
    )

    st.info(
        "Capture only traffic on devices and networks you are authorised to monitor."
    )

    # Initialise session state
    if "live_capture_controller" not in st.session_state:
        st.session_state.live_capture_controller = LiveCapture(interface="5")

    if "live_capture_path" not in st.session_state:
        st.session_state.live_capt