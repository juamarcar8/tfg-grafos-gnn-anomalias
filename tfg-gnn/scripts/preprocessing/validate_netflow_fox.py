from __future__ import annotations

import json
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[2]
PROCESSED_DIR = ROOT / "data" / "processed" / "fox"
NETFLOW_CSV = PROCESSED_DIR / "netflow_fox.csv"
VALIDATION_CSV = PROCESSED_DIR / "validacion_fox.csv"
SUMMARY_JSON = PROCESSED_DIR / "netflow_fox_validation_summary.json"

FORBIDDEN_NETFLOW_TOKENS = [
    "role",
    "network_cli",
    "network_serv",
    "label",
    "attack",
    "phase",
    "malicious",
    "attacker",
    "ground_truth",
    "srcRole",
    "dstRole",
    "srcNetwork",
    "dstNetwork",
]


def main() -> None:
    errors = []
    if not NETFLOW_CSV.exists():
        errors.append(f"missing {NETFLOW_CSV}")
    if not VALIDATION_CSV.exists():
        errors.append(f"missing {VALIDATION_CSV}")

    netflow = pd.read_csv(NETFLOW_CSV, nrows=1000) if NETFLOW_CSV.exists() else pd.DataFrame()
    validation = pd.read_csv(VALIDATION_CSV, nrows=1000) if VALIDATION_CSV.exists() else pd.DataFrame()

    forbidden_columns = [
        column
        for column in netflow.columns
        if any(token.lower() in column.lower() for token in FORBIDDEN_NETFLOW_TOKENS)
    ]
    if forbidden_columns:
        errors.append(f"forbidden netflow columns: {forbidden_columns}")

    required_netflow = {"flow_id", "src_ip", "dst_ip", "dst_port", "protocol", "window_id", "total_bytes", "total_packets"}
    required_validation = {"flow_id", "src_ip", "dst_ip", "dst_port", "protocol", "window_id", "label", "is_malicious", "is_attacker_flow"}
    missing_netflow = sorted(required_netflow - set(netflow.columns))
    missing_validation = sorted(required_validation - set(validation.columns))
    if missing_netflow:
        errors.append(f"missing netflow columns: {missing_netflow}")
    if missing_validation:
        errors.append(f"missing validation columns: {missing_validation}")

    full_netflow_rows = sum(1 for _ in open(NETFLOW_CSV, encoding="utf-8")) - 1 if NETFLOW_CSV.exists() else 0
    full_validation_rows = sum(1 for _ in open(VALIDATION_CSV, encoding="utf-8")) - 1 if VALIDATION_CSV.exists() else 0
    if full_netflow_rows != full_validation_rows:
        errors.append(f"row mismatch netflow={full_netflow_rows} validation={full_validation_rows}")

    summary = {
        "status": "ok" if not errors else "error",
        "netflowCsv": str(NETFLOW_CSV),
        "validationCsv": str(VALIDATION_CSV),
        "rowsNetflow": full_netflow_rows,
        "rowsValidation": full_validation_rows,
        "forbiddenColumnsDetected": forbidden_columns,
        "validationCsvUsedOnlyForEvaluation": True,
        "errors": errors,
        "validation": "NETFLOW FOX VALIDATION OK" if not errors else "NETFLOW FOX VALIDATION FAIL",
    }
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()

