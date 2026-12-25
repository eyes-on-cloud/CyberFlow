"""CSV and JSON export helpers for generated flows."""
import csv
import json
from pathlib import Path
from .models import FlowRecord


def export_json(flows: list[FlowRecord], destination: str | Path) -> Path:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps([flow.to_dict() for flow in flows], indent=2), encoding="utf-8")
    return path


def export_csv(flows: list[FlowRecord], destination: str | Path) -> Path:
    path = Path(destination)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [flow.to_dict() for flow in flows]
    if not rows:
        path.write_text("", encoding="utf-8")
        return path
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return path
