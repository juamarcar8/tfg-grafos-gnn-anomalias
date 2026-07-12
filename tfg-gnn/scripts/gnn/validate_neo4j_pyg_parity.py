from __future__ import annotations

import argparse
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT_DIR = ROOT / "data" / "gnn" / "neo4j_to_pyg" / "fox_fold3"
DEFAULT_ORIGINAL_DIR = ROOT / "data" / "gnn" / "netflow_fox" / "folds" / "fold_03_pre_attack_train"
DEFAULT_REPORT_DIR = ROOT / "data" / "reports" / "neo4j_to_pyg"

FORBIDDEN_FEATURE_TOKENS = [
    "role",
    "network",
    "label",
    "attack",
    "phase",
    "malicious",
    "attacker",
    "ground_truth",
    "knownscenario",
    "enterpriseasset",
    "networkzone",
    "scope",
    "servicekind",
]

SAFE_FEATURE_COLUMNS = [
    "log_total_bytes",
    "log_total_packets",
    "flows",
    "duration_sec",
    "avg_bytes_per_flow",
    "avg_packets_per_flow",
    "dst_port_log",
    "proto_tcp",
    "proto_udp",
    "source_tcp_complete",
    "source_tcp_nocomplete",
    "source_udp_complete",
    "relation_frequency_prior",
    "src_fanout_prior",
    "dst_service_indegree_prior",
    "is_relation_first_seen",
]

NUMERIC_COLUMNS = [
    "flows",
    "total_bytes",
    "total_packets",
    "bytes_src_to_dst",
    "bytes_dst_to_src",
    "packets_src_to_dst",
    "packets_dst_to_src",
    "duration_sec",
    "avg_bytes_per_flow",
    "avg_packets_per_flow",
    "source_tcp_complete",
    "source_tcp_nocomplete",
    "source_udp_complete",
    "relation_frequency_prior",
    "src_fanout_prior",
    "dst_service_indegree_prior",
    "is_relation_first_seen",
]


def clean_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): clean_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean_json(v) for v in value]
    if isinstance(value, tuple):
        return [clean_json(v) for v in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating, float)):
        if not math.isfinite(float(value)):
            return None
        return float(value)
    if isinstance(value, (pd.Timestamp, datetime)):
        return value.isoformat()
    if pd.isna(value) if not isinstance(value, (str, bytes, bool, type(None))) else False:
        return None
    return value


def detect_forbidden(columns: list[str]) -> list[str]:
    found = []
    for column in columns:
        lower = column.lower()
        if any(token in lower for token in FORBIDDEN_FEATURE_TOKENS):
            found.append(column)
    return sorted(set(found))


def load_csv(path: Path, parse_dates: list[str] | None = None) -> pd.DataFrame:
    if not path.exists():
        raise FileNotFoundError(path)
    parse_dates = [c for c in (parse_dates or []) if c in pd.read_csv(path, nrows=0).columns]
    return pd.read_csv(path, parse_dates=parse_dates)


def normalize_frame(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    if "windowId" in out.columns and "window_id" not in out.columns:
        out["window_id"] = out["windowId"]
    if "srcIp" in out.columns and "src_ip" not in out.columns:
        out["src_ip"] = out["srcIp"]
    if "dstIp" in out.columns and "dst_ip" not in out.columns:
        out["dst_ip"] = out["dstIp"]
    if "dstPort" in out.columns and "dst_port" not in out.columns:
        out["dst_port"] = out["dstPort"]
    if "proto" in out.columns and "protocol" not in out.columns:
        out["protocol"] = out["proto"]
    if "totalBytes" in out.columns and "total_bytes" not in out.columns:
        out["total_bytes"] = out["totalBytes"]
    if "totalPackets" in out.columns and "total_packets" not in out.columns:
        out["total_packets"] = out["totalPackets"]
    if "relationKey" not in out.columns and {"src_ip", "serviceId", "window_id"}.issubset(out.columns):
        out["relationKey"] = out["src_ip"].astype(str) + "|" + out["serviceId"].astype(str) + "|" + out["window_id"].astype(str)
    if "validationJoinKey" not in out.columns and {"window_id", "src_ip", "dst_ip", "dst_port", "protocol"}.issubset(out.columns):
        out["validationJoinKey"] = (
            out["window_id"].astype(str)
            + "|"
            + out["src_ip"].astype(str)
            + "|"
            + out["dst_ip"].astype(str)
            + "|"
            + out["dst_port"].astype("int64").astype(str)
            + "|"
            + out["protocol"].astype(str)
        )
    for col in ["window_start", "window_end", "first_seen", "last_seen"]:
        if col in out.columns:
            out[col] = pd.to_datetime(out[col], errors="coerce")
    return out


def basic_counts(df: pd.DataFrame) -> dict[str, Any]:
    return {
        "rows": int(len(df)),
        "windows": int(df["window_id"].nunique()) if "window_id" in df.columns else None,
        "sourceIps": int(df["src_ip"].nunique()) if "src_ip" in df.columns else None,
        "services": int(df["serviceId"].nunique()) if "serviceId" in df.columns else None,
        "validationJoinKeys": int(df["validationJoinKey"].nunique()) if "validationJoinKey" in df.columns else None,
        "relationKeys": int(df["relationKey"].nunique()) if "relationKey" in df.columns else None,
    }


def key_diff(left: pd.DataFrame, right: pd.DataFrame, column: str) -> dict[str, Any]:
    if column not in left.columns or column not in right.columns:
        return {"column": column, "available": False}
    left_keys = set(left[column].astype(str))
    right_keys = set(right[column].astype(str))
    return {
        "column": column,
        "available": True,
        "leftOnly": int(len(left_keys - right_keys)),
        "rightOnly": int(len(right_keys - left_keys)),
        "intersection": int(len(left_keys & right_keys)),
        "leftOnlySample": sorted(left_keys - right_keys)[:10],
        "rightOnlySample": sorted(right_keys - left_keys)[:10],
    }


def compare_numeric(left: pd.DataFrame, right: pd.DataFrame, key: str) -> list[dict[str, Any]]:
    common = sorted(set(left.columns) & set(right.columns) & set(NUMERIC_COLUMNS))
    if key not in left.columns or key not in right.columns:
        return []
    l = left[[key] + common].copy()
    r = right[[key] + common].copy()
    merged = l.merge(r, on=key, suffixes=("_neo4j", "_csv"), how="inner")
    rows = []
    for col in common:
        a = pd.to_numeric(merged[f"{col}_neo4j"], errors="coerce").fillna(0.0).to_numpy(dtype=float)
        b = pd.to_numeric(merged[f"{col}_csv"], errors="coerce").fillna(0.0).to_numpy(dtype=float)
        diff = np.abs(a - b)
        rows.append(
            {
                "column": col,
                "comparedRows": int(len(diff)),
                "maxAbsDiff": float(diff.max()) if len(diff) else None,
                "meanAbsDiff": float(diff.mean()) if len(diff) else None,
                "mismatchedRows": int((diff > 1e-6).sum()) if len(diff) else 0,
            }
        )
    return rows


def write_markdown(path: Path, report: dict[str, Any]) -> None:
    lines = [
        "# Paridad Neo4j -> PyG frente a CSV/Python",
        "",
        f"- Validación: `{report['validation']}`",
        f"- Estado de paridad: `{report['parityStatus']}`",
        f"- Generado: `{report['generatedAt']}`",
        "",
        "## Conteos",
        "",
        "| Split | Neo4j rows | CSV rows | Neo4j windows | CSV windows |",
        "|---|---:|---:|---:|---:|",
    ]
    for split, counts in report["counts"].items():
        n = counts["neo4j"]
        c = counts["csv"]
        lines.append(f"| {split} | {n.get('rows')} | {c.get('rows')} | {n.get('windows')} | {c.get('windows')} |")
    lines.extend(["", "## Claves", ""])
    for name, diff in report["keyDiffs"].items():
        lines.append(f"- `{name}`: leftOnly={diff.get('leftOnly')}, rightOnly={diff.get('rightOnly')}, intersection={diff.get('intersection')}")
    lines.extend(["", "## Diferencias numéricas principales", ""])
    lines.append("| Columna | Filas comparadas | Max abs diff | Filas distintas |")
    lines.append("|---|---:|---:|---:|")
    for row in report["numericComparisonFull"][:20]:
        lines.append(f"| {row['column']} | {row['comparedRows']} | {row['maxAbsDiff']} | {row['mismatchedRows']} |")
    lines.extend(
        [
            "",
            "## Features",
            "",
            f"- Features seguras auditadas: `{', '.join(SAFE_FEATURE_COLUMNS)}`",
            f"- Features prohibidas detectadas: `{report['forbiddenFeatureColumnsDetected']}`",
            "",
            "La comparación no escribe en Neo4j y no usa ground truth como feature.",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Valida paridad entre extracción Neo4j y artefactos CSV/PyG originales.")
    parser.add_argument("--scenario", default="fox")
    parser.add_argument("--input-dir", default=str(DEFAULT_INPUT_DIR))
    parser.add_argument("--original-dir", default=str(DEFAULT_ORIGINAL_DIR))
    parser.add_argument("--report-dir", default=str(DEFAULT_REPORT_DIR))
    args = parser.parse_args()

    if args.scenario != "fox":
        raise ValueError("Esta validación solo soporta scenario=fox.")

    input_dir = Path(args.input_dir)
    if not input_dir.is_absolute():
        input_dir = ROOT / input_dir
    original_dir = Path(args.original_dir)
    if not original_dir.is_absolute():
        original_dir = ROOT / original_dir
    report_dir = Path(args.report_dir)
    if not report_dir.is_absolute():
        report_dir = ROOT / report_dir
    report_dir.mkdir(parents=True, exist_ok=True)

    neo_full = normalize_frame(load_csv(input_dir / "neo4j_relation_windows_full.csv", ["window_start", "window_end", "first_seen", "last_seen"]))
    neo_train = normalize_frame(load_csv(input_dir / "neo4j_relation_windows_train.csv", ["window_start", "window_end", "first_seen", "last_seen"]))
    neo_test = normalize_frame(load_csv(input_dir / "neo4j_relation_windows_test.csv", ["window_start", "window_end", "first_seen", "last_seen"]))
    csv_full = normalize_frame(load_csv(original_dir / "inference_edges.csv", ["window_start", "window_end", "first_seen", "last_seen"]))
    csv_train = normalize_frame(load_csv(original_dir / "train_edges.csv", ["window_start", "window_end", "first_seen", "last_seen"]))
    csv_test = normalize_frame(load_csv(original_dir / "test_edges.csv", ["window_start", "window_end", "first_seen", "last_seen"]))

    counts = {
        "full": {"neo4j": basic_counts(neo_full), "csv": basic_counts(csv_full)},
        "train": {"neo4j": basic_counts(neo_train), "csv": basic_counts(csv_train)},
        "test": {"neo4j": basic_counts(neo_test), "csv": basic_counts(csv_test)},
    }
    key_diffs = {
        "full.validationJoinKey": key_diff(neo_full, csv_full, "validationJoinKey"),
        "full.relationKey": key_diff(neo_full, csv_full, "relationKey"),
        "train.validationJoinKey": key_diff(neo_train, csv_train, "validationJoinKey"),
        "test.validationJoinKey": key_diff(neo_test, csv_test, "validationJoinKey"),
    }
    numeric_full = compare_numeric(neo_full, csv_full, "validationJoinKey")
    numeric_train = compare_numeric(neo_train, csv_train, "validationJoinKey")
    numeric_test = compare_numeric(neo_test, csv_test, "validationJoinKey")
    forbidden = detect_forbidden(SAFE_FEATURE_COLUMNS)

    core_count_match = all(counts[s]["neo4j"]["rows"] == counts[s]["csv"]["rows"] for s in ["full", "train", "test"])
    core_key_match = all(
        diff.get("available")
        and diff.get("leftOnly") == 0
        and diff.get("rightOnly") == 0
        for name, diff in key_diffs.items()
        if name.endswith("validationJoinKey")
    )
    strict_numeric_columns = [
        row
        for row in numeric_full
        if row["column"] not in {"avg_bytes_per_flow", "avg_packets_per_flow"}
    ]
    strict_numeric_ok = all((row.get("mismatchedRows") or 0) == 0 for row in strict_numeric_columns)
    parity_status = "ok" if core_count_match and core_key_match and strict_numeric_ok and not forbidden else "warning"
    if not core_count_match or not core_key_match or forbidden:
        parity_status = "fail"

    report = {
        "status": "ok",
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "scenario": args.scenario,
        "inputDir": str(input_dir),
        "originalDir": str(original_dir),
        "counts": counts,
        "keyDiffs": key_diffs,
        "numericComparisonFull": numeric_full,
        "numericComparisonTrain": numeric_train,
        "numericComparisonTest": numeric_test,
        "forbiddenFeatureColumnsDetected": forbidden,
        "notes": [
            "avg_bytes_per_flow y avg_packets_per_flow pueden diferir si Neo4j conserva medias agregadas frente a medias por flujo del CSV original.",
            "La paridad operacional exige conteos y claves iguales; las diferencias numéricas se reportan para trazabilidad.",
        ],
        "parityStatus": parity_status,
        "validation": "NEO4J PYG PARITY OK" if parity_status == "ok" else ("NEO4J PYG PARITY FAIL" if parity_status == "fail" else "NEO4J PYG PARITY WARNING"),
    }
    json_path = report_dir / "02_parity_report.json"
    md_path = report_dir / "02_parity_report.md"
    json_path.write_text(json.dumps(clean_json(report), indent=2, ensure_ascii=False), encoding="utf-8")
    write_markdown(md_path, report)
    print(json.dumps(clean_json(report), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
