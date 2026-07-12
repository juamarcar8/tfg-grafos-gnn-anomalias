from __future__ import annotations

import argparse
import json
import math
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT_DIR = ROOT / "data" / "gnn" / "neo4j_to_pyg" / "fox_fold3"
DEFAULT_VALIDATION = ROOT / "data" / "processed" / "fox" / "validacion_fox.csv"

FOLD3_TRAIN_START = "2022-01-15T00:00:00"
FOLD3_TRAIN_END = "2022-01-17T09:04:45"
FOLD3_TEST_START = "2022-01-17T09:04:46"
FOLD3_TEST_END = "2022-01-19T23:59:59"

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


def clean_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): clean_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean_json(v) for v in value]
    if isinstance(value, tuple):
        return [clean_json(v) for v in value]
    if isinstance(value, (pd.Timestamp, datetime)):
        return value.isoformat()
    if pd.isna(value) if not isinstance(value, (str, bytes, bool, type(None))) else False:
        return None
    return value


def bool_series(series: pd.Series) -> pd.Series:
    if series.dtype == bool:
        return series.fillna(False)
    return series.astype(str).str.lower().isin({"true", "1", "yes", "y"})


def connect():
    uri = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is required; no password is hardcoded by this script.")
    return GraphDatabase.driver(uri, auth=(user, password))


def to_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None:
            return default
        out = float(value)
        return out if math.isfinite(out) else default
    except Exception:
        return default


def to_int(value: Any, default: int = 0) -> int:
    try:
        if value is None:
            return default
        return int(float(value))
    except Exception:
        return default


def parse_datetime(value: Any) -> pd.Timestamp:
    if value is None or value == "":
        return pd.NaT
    return pd.to_datetime(value, errors="coerce")


def infer_phase_from_label(label: str) -> str:
    text = str(label or "").lower()
    if not text or "benign" in text:
        return ""
    if "host_discover" in text or "network_scan" in text:
        return "network_scans"
    if "service_scan" in text:
        return "service_scans"
    if "wpscan" in text:
        return "wpscan"
    if "dirb" in text:
        return "dirb"
    if "webshell" in text or "web shell" in text:
        return "webshell"
    if "cracking" in text or "brute" in text:
        return "cracking"
    if "reverse_shell" in text or "reverse shell" in text:
        return "reverse_shell"
    if "privilege" in text:
        return "privilege_escalation"
    if "exfiltration" in text or "dnsteal" in text:
        return "dnsteal"
    if "service_stop" in text or "service stop" in text:
        return "service_stop"
    return ""


def build_validation_truth(validation_csv: Path) -> pd.DataFrame:
    validation = pd.read_csv(validation_csv, parse_dates=["start_time"])
    required = {"window_id", "src_ip", "dst_ip", "dst_port", "protocol", "is_malicious", "is_attacker_flow"}
    missing = sorted(required - set(validation.columns))
    if missing:
        raise RuntimeError(f"validacion_fox.csv no contiene columnas requeridas: {missing}")
    validation["is_malicious"] = bool_series(validation["is_malicious"])
    validation["is_attacker_flow"] = bool_series(validation["is_attacker_flow"])
    if "attack_phase" not in validation.columns:
        validation["attack_phase"] = ""
    if "label" not in validation.columns:
        validation["label"] = ""
    validation["attack_phase"] = validation["attack_phase"].fillna("").astype(str)
    inferred = validation["label"].fillna("").astype(str).map(infer_phase_from_label)
    validation["attack_phase"] = validation["attack_phase"].where(validation["attack_phase"].str.strip() != "", inferred)
    validation["ground_truth_anomaly"] = validation["is_malicious"] | validation["is_attacker_flow"]
    validation["validationJoinKey"] = (
        validation["window_id"].astype(str)
        + "|"
        + validation["src_ip"].astype(str)
        + "|"
        + validation["dst_ip"].astype(str)
        + "|"
        + validation["dst_port"].astype("int64").astype(str)
        + "|"
        + validation["protocol"].astype(str)
    )
    rel_truth = (
        validation.groupby("validationJoinKey", as_index=False)
        .agg(ground_truth_anomaly=("ground_truth_anomaly", "max"))
    )
    return rel_truth


def source_flags(source_files: Any) -> dict[str, bool]:
    values = source_files if isinstance(source_files, list) else [source_files]
    values = {str(v) for v in values if v is not None}
    return {
        "source_tcp_complete": "tcp_complete" in values,
        "source_tcp_nocomplete": "tcp_nocomplete" in values,
        "source_udp_complete": "udp_complete" in values,
    }


def fetch_relation_windows() -> pd.DataFrame:
    query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
    RETURN
      src.ip AS srcIp,
      svc.id AS serviceId,
      coalesce(svc.ip, split(svc.id, ':')[0]) AS dstIp,
      svc.port AS dstPort,
      svc.proto AS proto,
      r.windowId AS windowId,
      coalesce(r.start, w.start) AS windowStart,
      coalesce(r.end, w.end) AS windowEnd,
      r.flows AS flows,
      r.totalBytes AS totalBytes,
      r.totalPackets AS totalPackets,
      r.bytesSrcToDst AS bytesSrcToDst,
      r.bytesDstToSrc AS bytesDstToSrc,
      r.packetsSrcToDst AS packetsSrcToDst,
      r.packetsDstToSrc AS packetsDstToSrc,
      r.durationSum AS durationSec,
      r.avgBytesPerFlow AS avgBytesPerFlow,
      r.avgPacketsPerFlow AS avgPacketsPerFlow,
      r.firstSeen AS firstSeen,
      r.lastSeen AS lastSeen,
      r.sourceFiles AS sourceFiles,
      r.relationKey AS neo4jRelationKey
    ORDER BY windowStart, srcIp, serviceId
    """
    rows: list[dict[str, Any]] = []
    with connect() as driver:
        with driver.session(database="neo4j") as session:
            for record in session.run(query):
                rows.append(dict(record))
    if not rows:
        raise RuntimeError("No se encontraron relaciones OBSERVED_IN_WINDOW en Neo4j.")
    return pd.DataFrame(rows)


def normalize_relation_windows(raw: pd.DataFrame, start: str | None, end: str | None) -> pd.DataFrame:
    rows = []
    for record in raw.to_dict(orient="records"):
        flags = source_flags(record.get("sourceFiles"))
        window_start = parse_datetime(record.get("windowStart"))
        window_end = parse_datetime(record.get("windowEnd"))
        first_seen = parse_datetime(record.get("firstSeen")) if record.get("firstSeen") else window_start
        last_seen = parse_datetime(record.get("lastSeen")) if record.get("lastSeen") else window_end
        service_id = str(record.get("serviceId") or "")
        dst_ip = str(record.get("dstIp") or (service_id.split(":", 1)[0] if ":" in service_id else ""))
        proto = str(record.get("proto") or (service_id.rsplit("/", 1)[1] if "/" in service_id else "")).lower()
        dst_port = to_int(record.get("dstPort") or (service_id.split(":", 1)[1].split("/", 1)[0] if ":" in service_id else 0))
        flows = to_int(record.get("flows"), 0)
        total_bytes = to_float(record.get("totalBytes"), 0.0)
        total_packets = to_float(record.get("totalPackets"), 0.0)
        avg_bpf = to_float(record.get("avgBytesPerFlow"), total_bytes / max(flows, 1))
        avg_ppf = to_float(record.get("avgPacketsPerFlow"), total_packets / max(flows, 1))
        rows.append(
            {
                "window_id": str(record.get("windowId")),
                "window_start": window_start,
                "window_end": window_end,
                "src_ip": str(record.get("srcIp")),
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": proto,
                "serviceId": service_id,
                "flows": flows,
                "total_bytes": total_bytes,
                "total_packets": total_packets,
                "bytes_src_to_dst": to_float(record.get("bytesSrcToDst"), 0.0),
                "bytes_dst_to_src": to_float(record.get("bytesDstToSrc"), 0.0),
                "packets_src_to_dst": to_float(record.get("packetsSrcToDst"), 0.0),
                "packets_dst_to_src": to_float(record.get("packetsDstToSrc"), 0.0),
                "duration_sec": to_float(record.get("durationSec"), 0.0),
                "avg_bytes_per_flow": avg_bpf,
                "avg_packets_per_flow": avg_ppf,
                **flags,
                "first_seen": first_seen,
                "last_seen": last_seen,
                "neo4jRelationKey": record.get("neo4jRelationKey"),
            }
        )
    df = pd.DataFrame(rows)
    for col in ["window_start", "window_end", "first_seen", "last_seen"]:
        df[col] = pd.to_datetime(df[col], errors="coerce")
    if start:
        df = df[df["window_start"] >= pd.Timestamp(start)]
    if end:
        df = df[df["window_start"] <= pd.Timestamp(end)]
    df = df.sort_values(["window_start", "src_ip", "serviceId"]).reset_index(drop=True)
    df["edge_id"] = [f"edge_{i:06d}" for i in range(len(df))]
    df["relation_key"] = df["src_ip"].astype(str) + "|" + df["serviceId"].astype(str)
    df["relationKey"] = df["src_ip"].astype(str) + "|" + df["serviceId"].astype(str) + "|" + df["window_id"].astype(str)
    df["validationJoinKey"] = (
        df["window_id"].astype(str)
        + "|"
        + df["src_ip"].astype(str)
        + "|"
        + df["dst_ip"].astype(str)
        + "|"
        + df["dst_port"].astype("int64").astype(str)
        + "|"
        + df["protocol"].astype(str)
    )
    relation_counts: dict[str, int] = {}
    src_seen: dict[str, set[str]] = {}
    service_seen: dict[str, set[str]] = {}
    rel_prior: list[int] = []
    src_fanout: list[int] = []
    service_indegree: list[int] = []
    for row in df.itertuples(index=False):
        rel_key = row.relation_key
        src = row.src_ip
        service = row.serviceId
        rel_prior.append(relation_counts.get(rel_key, 0))
        src_fanout.append(len(src_seen.get(src, set())))
        service_indegree.append(len(service_seen.get(service, set())))
        relation_counts[rel_key] = relation_counts.get(rel_key, 0) + 1
        src_seen.setdefault(src, set()).add(service)
        service_seen.setdefault(service, set()).add(src)
    df["relation_frequency_prior"] = rel_prior
    df["src_fanout_prior"] = src_fanout
    df["dst_service_indegree_prior"] = service_indegree
    df["is_relation_first_seen"] = (df["relation_frequency_prior"] == 0).astype(int)
    return df


def write_markdown_summary(path: Path, summary: dict[str, Any]) -> None:
    lines = [
        "# Extracción Neo4j → PyG",
        "",
        f"- Estado: `{summary['status']}`",
        f"- Escenario: `{summary['scenario']}`",
        f"- Relation-windows full: `{summary['fullRelationWindows']}`",
        f"- Relation-windows train Fold 3 limpias: `{summary['trainRelationWindows']}`",
        f"- Relation-windows test Fold 3: `{summary['testRelationWindows']}`",
        f"- Windows full: `{summary['fullWindows']}`",
        f"- IPs origen full: `{summary['fullSourceIps']}`",
        f"- Services full: `{summary['fullServices']}`",
        f"- Columnas prohibidas como features: `{summary['forbiddenFeatureColumnsDetected']}`",
        "",
        "La extracción es read-only: no crea ni modifica nodos, relaciones ni propiedades en Neo4j.",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Extrae relation-windows desde Neo4j para PyTorch Geometric.")
    parser.add_argument("--scenario", default="fox")
    parser.add_argument("--start", default=None)
    parser.add_argument("--end", default=None)
    parser.add_argument("--exclude-ip", action="append", default=["192.168.130.77"])
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--split", choices=["all", "train", "test", "full"], default="all")
    parser.add_argument("--validation-csv", default=str(DEFAULT_VALIDATION.relative_to(ROOT)))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if args.scenario != "fox":
        raise ValueError("Esta prueba operativa solo soporta scenario=fox.")

    output_dir = Path(args.output_dir)
    if not output_dir.is_absolute():
        output_dir = ROOT / output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    validation_csv = Path(args.validation_csv)
    if not validation_csv.is_absolute():
        validation_csv = ROOT / validation_csv

    raw = fetch_relation_windows()
    full = normalize_relation_windows(raw, args.start, args.end)
    rel_truth = build_validation_truth(validation_csv)
    full = full.merge(rel_truth, on="validationJoinKey", how="left")
    full["ground_truth_anomaly_for_train_cleaning"] = full["ground_truth_anomaly"].fillna(False).astype(bool)
    full = full.drop(columns=["ground_truth_anomaly"])

    train_start = pd.Timestamp(FOLD3_TRAIN_START)
    train_end = pd.Timestamp(FOLD3_TRAIN_END)
    test_start = pd.Timestamp(FOLD3_TEST_START)
    test_end = pd.Timestamp(FOLD3_TEST_END)
    excluded = set(args.exclude_ip or [])
    train_mask = (full["first_seen"] >= train_start) & (full["last_seen"] <= train_end)
    if excluded:
        train_mask &= ~full["src_ip"].isin(excluded) & ~full["dst_ip"].isin(excluded)
    train_mask &= ~full["ground_truth_anomaly_for_train_cleaning"].astype(bool)
    test_mask = (full["last_seen"] >= test_start) & (full["first_seen"] <= test_end)
    train = full.loc[train_mask].copy().reset_index(drop=True)
    test = full.loc[test_mask].copy().reset_index(drop=True)

    feature_columns = [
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
    forbidden = [c for c in feature_columns if any(token in c.lower() for token in FORBIDDEN_FEATURE_TOKENS)]
    summary = {
        "status": "ok",
        "scenario": args.scenario,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "source": "Neo4j Device-OBSERVED_IN_WINDOW-Service read-only extraction",
        "outputDir": str(output_dir),
        "fullRelationWindows": int(len(full)),
        "trainRelationWindows": int(len(train)),
        "testRelationWindows": int(len(test)),
        "fullWindows": int(full["window_id"].nunique()),
        "trainWindows": int(train["window_id"].nunique()),
        "testWindows": int(test["window_id"].nunique()),
        "fullSourceIps": int(full["src_ip"].nunique()),
        "fullServices": int(full["serviceId"].nunique()),
        "excludedIpsFromTrain": sorted(excluded),
        "trainStart": FOLD3_TRAIN_START,
        "trainEnd": FOLD3_TRAIN_END,
        "testStart": FOLD3_TEST_START,
        "testEnd": FOLD3_TEST_END,
        "validationCsvUsedOnlyForTrainingCleaningAndEvaluation": True,
        "forbiddenFeatureColumnsDetected": forbidden,
        "columns": list(full.columns),
        "artifacts": {
            "full": str(output_dir / "neo4j_relation_windows_full.csv"),
            "train": str(output_dir / "neo4j_relation_windows_train.csv"),
            "test": str(output_dir / "neo4j_relation_windows_test.csv"),
            "summaryJson": str(output_dir / "neo4j_extraction_summary.json"),
            "summaryMarkdown": str(output_dir / "neo4j_extraction_summary.md"),
        },
        "validation": "NEO4J TO PYG EXTRACTION OK" if not forbidden else "NEO4J TO PYG EXTRACTION WARNING",
    }
    if not args.dry_run:
        full.to_csv(output_dir / "neo4j_relation_windows_full.csv", index=False)
        train.to_csv(output_dir / "neo4j_relation_windows_train.csv", index=False)
        test.to_csv(output_dir / "neo4j_relation_windows_test.csv", index=False)
        (output_dir / "neo4j_extraction_summary.json").write_text(json.dumps(clean_json(summary), indent=2, ensure_ascii=False), encoding="utf-8")
        write_markdown_summary(output_dir / "neo4j_extraction_summary.md", summary)
    print(json.dumps(clean_json(summary), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
