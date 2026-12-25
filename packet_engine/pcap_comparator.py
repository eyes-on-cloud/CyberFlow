import pandas as pd


def compare_capture_metrics(capture_a, capture_b):
    """
    Compare the summary metrics of two PCAP analyses.
    """

    metrics = [
        ("Packets", "packet_count"),
        ("Network Flows", "flow_count"),
        ("ML Anomalies", "anomaly_count"),
        ("Suspicious Windows", "suspicious_windows"),
        (
            "Correlated Anomalous Flows",
            "correlated_anomalous_flows"
        )
    ]

    rows = []

    for label, key in metrics:
        value_a = int(capture_a[key])
        value_b = int(capture_b[key])

        difference = value_b - value_a

        if value_a != 0:
            percentage_change = (
                difference / value_a
            ) * 100
        else:
            percentage_change = None

        rows.append({
            "Metric": label,
            "Capture A": value_a,
            "Capture B": value_b,
            "Difference": difference,
            "Percentage Change": percentage_change
        })

    return pd.DataFrame(rows)


def compare_protocol_distribution(capture_a, capture_b):
    """Compare protocol counts between two captures."""

    file_a = pd.read_csv(
        f"{capture_a['result_dir']}/flows.csv"
    )

    file_b = pd.read_csv(
        f"{capture_b['result_dir']}/flows.csv"
    )

    counts_a = file_a["protocol"].value_counts()
    counts_b = file_b["protocol"].value_counts()

    comparison = pd.concat(
        [counts_a, counts_b],
        axis=1
    ).fillna(0)

    comparison.columns = [
        "Capture A",
        "Capture B"
    ]

    comparison.index.name = "Protocol"

    return comparison.reset_index()


def compare_top_ports(capture_a, capture_b):
    """Compare the most common canonicalized flow endpoint ports."""

    file_a = pd.read_csv(
        f"{capture_a['result_dir']}/flows.csv"
    )

    file_b = pd.read_csv(
        f"{capture_b['result_dir']}/flows.csv"
    )

    ports_a = file_a["dst_port"].value_counts()
    ports_b = file_b["dst_port"].value_counts()

    comparison = pd.concat(
        [ports_a, ports_b],
        axis=1
    ).fillna(0)

    comparison.columns = [
        "Capture A",
        "Capture B"
    ]

    comparison.index.name = "Flow Endpoint Port"

    return (
        comparison
        .sort_values(
            ["Capture A", "Capture B"],
            ascending=False
        )
        .head(15)
        .reset_index()
    )