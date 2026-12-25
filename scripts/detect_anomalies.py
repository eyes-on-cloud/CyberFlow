
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest


PROJECT_ROOT = Path(__file__).resolve().parent.parent

FEATURE_FILE = PROJECT_ROOT / "exports" / "features.csv"
FLOW_FILE = PROJECT_ROOT / "exports" / "flows.csv"

OUTPUT_DIR = PROJECT_ROOT / "exports"
MODEL_DIR = PROJECT_ROOT / "models"

RESULT_FILE = OUTPUT_DIR / "anomaly_results.csv"
MODEL_FILE = MODEL_DIR / "isolation_forest.joblib"

CONTAMINATION = 0.05
RANDOM_STATE = 42


def main():
    if not FEATURE_FILE.exists():
        raise FileNotFoundError(f"Features not found: {FEATURE_FILE}")

    if not FLOW_FILE.exists():
        raise FileNotFoundError(f"Flows not found: {FLOW_FILE}")

    features = pd.read_csv(FEATURE_FILE)
    flows = pd.read_csv(FLOW_FILE)

    if len(features) != len(flows):
        raise ValueError(
            "Feature and flow row counts do not match."
        )

    if not np.isfinite(features.to_numpy()).all():
        raise ValueError(
            "Feature matrix contains missing or infinite values."
        )

    print(f"Training data shape: {features.shape}")

    model = IsolationForest(
        n_estimators=200,
        contamination=CONTAMINATION,
        random_state=RANDOM_STATE,
        n_jobs=-1
    )

    model.fit(features)

    predictions = model.predict(features)
    scores = model.decision_function(features)

    results = flows.copy()
    results["anomaly_score"] = scores
    results["prediction"] = predictions

    results["status"] = np.where(
        predictions == -1,
        "Anomaly",
        "Normal"
    )

    results = results.sort_values(
        by="anomaly_score",
        ascending=True
    )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    results.to_csv(RESULT_FILE, index=False)

    joblib.dump(
        {
            "model": model,
            "feature_columns": list(features.columns),
            "contamination": CONTAMINATION,
            "random_state": RANDOM_STATE
        },
        MODEL_FILE
    )

    anomaly_count = int((predictions == -1).sum())
    normal_count = int((predictions == 1).sum())

    print("\nIsolation Forest training completed.")
    print(f"Total flows: {len(results)}")
    print(f"Normal flows: {normal_count}")
    print(f"Anomalous flows: {anomaly_count}")
    print(f"Anomaly percentage: {anomaly_count / len(results) * 100:.2f}%")

    print(f"\nResults saved to: {RESULT_FILE}")
    print(f"Model saved to: {MODEL_FILE}")

    print("\nTop 10 most anomalous flows:")
    print(
        results[
            [
                "flow_id",
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "packet_count",
                "byte_count",
                "anomaly_score",
                "status"
            ]
        ].head(10).to_string(index=False)
    )


if __name__ == "__main__":
    main()
