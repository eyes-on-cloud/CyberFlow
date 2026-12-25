
from pathlib import Path

import numpy as np
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent

INPUT_FILE = PROJECT_ROOT / "exports" / "flows.csv"
OUTPUT_DIR = PROJECT_ROOT / "exports"
OUTPUT_FILE = OUTPUT_DIR / "features.csv"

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


def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(f"Input file not found: {INPUT_FILE}")

    df = pd.read_csv(INPUT_FILE)

    print(f"Original dataset shape: {df.shape}")

    missing_columns = [
        col for col in SELECTED_FEATURES
        if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Required features missing: {missing_columns}"
        )

    feature_df = df[SELECTED_FEATURES].copy()

    if feature_df.isna().any().any():
        raise ValueError("Missing values found in feature matrix.")

    if not np.isfinite(feature_df.to_numpy()).all():
        raise ValueError("Infinite or invalid values found.")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    feature_df.to_csv(OUTPUT_FILE, index=False)

    print("\nFeature preparation successful.")
    print(f"Final feature matrix shape: {feature_df.shape}")
    print(f"Missing values: {feature_df.isna().sum().sum()}")
    print(
        "Infinite values:",
        np.isinf(feature_df.to_numpy()).sum()
    )

    print("\nSelected features:")
    for column in feature_df.columns:
        print(f"- {column}")

    print(f"\nSaved to: {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
