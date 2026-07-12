from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SCORES = ROOT / "data" / "gnn" / "netflow_fox" / "gnn_scores.csv"
DEFAULT_METRICS = ROOT / "data" / "gnn" / "netflow_fox" / "gnn_metrics.json"
REPORT_DIR = ROOT / "data" / "reports" / "neo4j_diagnostics"


def resolve_path(value: str) -> Path:
    path = Path(value)
    if path.is_absolute():
        return path
    return ROOT / path


def read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def records(df: pd.DataFrame) -> list[dict[str, Any]]:
    return df.where(pd.notnull(df), None).to_dict("records")


def normalize_scores(path: Path, model_type: str, model_run_id: str | None) -> pd.DataFrame:
    df = pd.read_csv(path)
    aliases = {
        "src_ip": "srcIp",
        "dst_ip": "dstIp",
        "dst_port": "dstPort",
        "protocol": "proto",
        "window_id": "windowId",
        "service_id": "serviceId",
        "anomaly_score": "anomalyScore",
        "reconstruction_error": "reconstructionError",
        "is_anomaly": "isAnomaly",
        "anomaly_threshold": "anomalyThreshold",
        "score_percentile": "scorePercentile",
    }
    df = df.rename(columns={k: v for k, v in aliases.items() if k in df.columns})
    if "serviceId" not in df.columns:
        required_for_service = {"dstIp", "dstPort", "proto"}
        missing = sorted(required_for_service - set(df.columns))
        if missing:
            raise ValueError(f"No se puede construir serviceId; faltan columnas {missing}")
        df["serviceId"] = df["dstIp"].astype(str) + ":" + df["dstPort"].astype("int64").astype(str) + "/" + df["proto"].astype(str)
    required = {"srcIp", "dstIp", "dstPort", "proto", "serviceId", "windowId", "anomalyScore", "isAnomaly"}
    missing = sorted(required - set(df.columns))
    if missing:
        raise ValueError(f"scores CSV missing columns: {missing}")
    if "reconstructionError" not in df.columns:
        df["reconstructionError"] = df["anomalyScore"]
    if "anomalyThreshold" not in df.columns:
        df["anomalyThreshold"] = None
    if "scorePercentile" not in df.columns:
        df["scorePercentile"] = None
    if "gnnModelType" not in df.columns:
        df["gnnModelType"] = model_type
    else:
        df["gnnModelType"] = df["gnnModelType"].fillna(model_type)
    if "gnnModelRunId" not in df.columns or df["gnnModelRunId"].fillna("").astype(str).str.strip().eq("").all():
        df["gnnModelRunId"] = model_run_id or f"{model_type}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    elif model_run_id:
        df["gnnModelRunId"] = model_run_id
    if "evaluatedAt" not in df.columns:
        df["evaluatedAt"] = datetime.now(timezone.utc).isoformat()
    if "validationJoinKey" not in df.columns:
        df["validationJoinKey"] = (
            df["windowId"].astype(str)
            + "|"
            + df["srcIp"].astype(str)
            + "|"
            + df["dstIp"].astype(str)
            + "|"
            + df["dstPort"].astype("int64").astype(str)
            + "|"
            + df["proto"].astype(str)
        )
    # The v2 Neo4j importer stores compact graph keys:
    # validationJoinKey = windowId|srcIp|serviceId
    # relationKey = srcIp|serviceId|windowId
    # Keep the CSV validation key intact for traceability, but match with the real graph keys.
    df["csvValidationJoinKey"] = df["validationJoinKey"].astype(str)
    df["neo4jValidationJoinKey"] = df["windowId"].astype(str) + "|" + df["srcIp"].astype(str) + "|" + df["serviceId"].astype(str)
    df["relationKey"] = df["srcIp"].astype(str) + "|" + df["serviceId"].astype(str) + "|" + df["windowId"].astype(str)
    df["isAnomaly"] = df["isAnomaly"].astype(bool)
    cols = [
        "srcIp",
        "dstIp",
        "dstPort",
        "proto",
        "serviceId",
        "windowId",
        "relationKey",
        "validationJoinKey",
        "csvValidationJoinKey",
        "neo4jValidationJoinKey",
        "gnnModelType",
        "gnnModelRunId",
        "anomalyScore",
        "reconstructionError",
        "isAnomaly",
        "anomalyThreshold",
        "scorePercentile",
        "evaluatedAt",
    ]
    return df[cols]


def connect():
    uri = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is required; no password is hardcoded by this script.")
    return GraphDatabase.driver(uri, auth=(user, password))


def create_indexes(session) -> list[str]:
    statements = [
        "CREATE INDEX observed_validation_join_key_idx IF NOT EXISTS FOR ()-[r:OBSERVED_IN_WINDOW]-() ON (r.validationJoinKey)",
        "CREATE INDEX observed_window_relation_key_idx IF NOT EXISTS FOR ()-[r:OBSERVED_IN_WINDOW]-() ON (r.windowId, r.relationKey)",
        "CREATE INDEX observed_window_id_idx IF NOT EXISTS FOR ()-[r:OBSERVED_IN_WINDOW]-() ON (r.windowId)",
        "CREATE INDEX observed_relation_key_idx IF NOT EXISTS FOR ()-[r:OBSERVED_IN_WINDOW]-() ON (r.relationKey)",
        "CREATE CONSTRAINT gnn_model_run_id IF NOT EXISTS FOR (m:GnnModelRun) REQUIRE m.id IS UNIQUE",
    ]
    executed = []
    for statement in statements:
        session.run(statement).consume()
        executed.append(statement)
    return executed


def neo4j_counts(session) -> dict[str, Any]:
    return dict(
        session.run(
            """
            MATCH (d:Device) WITH count(d) AS devices
            MATCH (s:Service) WITH devices, count(s) AS services
            MATCH (w:TimeWindow) WITH devices, services, count(w) AS windows
            MATCH ()-[r:OBSERVED_IN_WINDOW]->()
            RETURN devices, services, windows, count(r) AS observedInWindow,
            sum(CASE WHEN r.anomalyScore IS NOT NULL OR r.reconstructionError IS NOT NULL THEN 1 ELSE 0 END) AS scoredRelationships,
            sum(CASE WHEN coalesce(r.isAnomaly,false)=true THEN 1 ELSE 0 END) AS anomalousRelationships
            """
        ).single()
    )


def count_matches(session, rows: list[dict[str, Any]]) -> dict[str, Any]:
    result = session.run(
        """
        UNWIND $rows AS row
        OPTIONAL MATCH ()-[rv:OBSERVED_IN_WINDOW {validationJoinKey: row.neo4jValidationJoinKey}]->()
        WITH row, rv
        OPTIONAL MATCH ()-[rk:OBSERVED_IN_WINDOW {windowId: row.windowId, relationKey: row.relationKey}]->()
        WITH row, rv, rk, coalesce(rv, rk) AS rel
        RETURN count(row) AS rows,
               count(rel) AS matched,
               count(rv) AS matchedByValidationJoinKey,
               count(rk) AS matchedByWindowRelationKey,
               collect(CASE WHEN rel IS NULL THEN row.neo4jValidationJoinKey ELSE NULL END)[0..10] AS missingExamples
        """,
        rows=rows,
    ).single()
    return dict(result)


def import_batch(session, rows: list[dict[str, Any]]) -> dict[str, int]:
    result = session.run(
        """
        UNWIND $rows AS row
        OPTIONAL MATCH ()-[rv:OBSERVED_IN_WINDOW {validationJoinKey: row.neo4jValidationJoinKey}]->()
        WITH row, rv
        OPTIONAL MATCH ()-[rk:OBSERVED_IN_WINDOW {windowId: row.windowId, relationKey: row.relationKey}]->()
        WITH row, coalesce(rv, rk) AS r
        FOREACH (_ IN CASE WHEN r IS NULL THEN [] ELSE [1] END |
            SET r.gnnModelType = row.gnnModelType,
                r.gnnModelRunId = row.gnnModelRunId,
                r.anomalyScore = row.anomalyScore,
                r.reconstructionError = row.reconstructionError,
                r.isAnomaly = row.isAnomaly,
                r.anomalyThreshold = row.anomalyThreshold,
                r.scorePercentile = row.scorePercentile,
                r.evaluatedAt = row.evaluatedAt,
                r.validationJoinKey = row.neo4jValidationJoinKey,
                r.csvValidationJoinKey = row.csvValidationJoinKey,
                r.relationKey = row.relationKey
        )
        RETURN count(row) AS rows, count(r) AS updated
        """,
        rows=rows,
    ).single()
    return {"rows": int(result["rows"]), "updated": int(result["updated"])}


def update_model_run(session, metrics: dict[str, Any], model_type: str, model_run_id: str, threshold: float | None, dry_run: bool) -> bool:
    if dry_run:
        return False
    session.run(
        """
        MERGE (m:GnnModelRun {id: $id})
        SET m.modelType = $modelType,
            m.threshold = $threshold,
            m.precision = $precision,
            m.recall = $recall,
            m.f1 = $f1,
            m.prAuc = $prAuc,
            m.rocAuc = $rocAuc,
            m.updatedAt = datetime()
        """,
        id=model_run_id,
        modelType=model_type,
        threshold=threshold,
        precision=metrics.get("precision"),
        recall=metrics.get("recall"),
        f1=metrics.get("f1") or metrics.get("f1_score"),
        prAuc=metrics.get("pr_auc"),
        rocAuc=metrics.get("roc_auc"),
    ).consume()
    return True


def write_markdown(path: Path, title: str, summary: dict[str, Any]) -> None:
    lines = [
        f"# {title}",
        "",
        "```json",
        json.dumps(summary, indent=2, ensure_ascii=False, default=str),
        "```",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores-csv", default=str(DEFAULT_SCORES))
    parser.add_argument("--metrics-json", default=str(DEFAULT_METRICS))
    parser.add_argument("--model-type", default="pyg_gnn_v2_netflow")
    parser.add_argument("--model-run-id", default=None)
    parser.add_argument("--batch-size", type=int, default=1000)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--create-indexes", action="store_true")
    parser.add_argument("--report-prefix", default=None)
    args = parser.parse_args()

    start_time = time.time()
    scores_path = resolve_path(args.scores_csv)
    metrics_path = resolve_path(args.metrics_json)
    metrics = read_json(metrics_path)
    scores = normalize_scores(scores_path, args.model_type, args.model_run_id)
    if args.limit:
        scores = scores.head(args.limit).copy()
    model_run_id = str(scores["gnnModelRunId"].iloc[0]) if len(scores) else (args.model_run_id or args.model_type)
    threshold = metrics.get("anomaly_threshold") or metrics.get("threshold")
    rows = records(scores)

    driver = connect()
    indexes_created: list[str] = []
    with driver.session() as session:
        before = neo4j_counts(session)
        if args.create_indexes:
            indexes_created = create_indexes(session)
        match_summary = count_matches(session, rows)
        updated = 0
        processed = 0
        if not args.dry_run:
            update_model_run(session, metrics, args.model_type, model_run_id, threshold, args.dry_run)
            for start in range(0, len(rows), args.batch_size):
                batch = rows[start : start + args.batch_size]
                batch_result = import_batch(session, batch)
                processed += batch_result["rows"]
                updated += batch_result["updated"]
                print(f"processed={processed} updated={updated} total={len(rows)}")
        after = neo4j_counts(session)
    driver.close()

    summary = {
        "status": "ok" if int(match_summary["matched"]) == len(rows) else "warning",
        "dryRun": bool(args.dry_run),
        "scoresCsv": str(scores_path),
        "metricsJson": str(metrics_path),
        "modelType": args.model_type,
        "modelRunId": model_run_id,
        "batchSize": args.batch_size,
        "limit": args.limit,
        "rowsInput": int(len(rows)),
        "matchSummary": match_summary,
        "relationshipsUpdated": int(updated) if not args.dry_run else 0,
        "missingRelationships": int(len(rows) - int(match_summary["matched"])),
        "indexesCreatedOrEnsured": indexes_created,
        "beforeCounts": before,
        "afterCounts": after,
        "elapsedSeconds": round(time.time() - start_time, 3),
        "validation": "NETFLOW GNN SCORES SAFE IMPORT OK" if int(match_summary["matched"]) == len(rows) else "NETFLOW GNN SCORES SAFE IMPORT WARNING",
    }
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    prefix = args.report_prefix
    if not prefix:
        if args.dry_run:
            prefix = "score_import_dry_run"
        elif args.limit:
            prefix = "score_import_test"
        else:
            prefix = "score_import_final"
    write_json(REPORT_DIR / f"{prefix}.json", summary)
    write_markdown(REPORT_DIR / f"{prefix}.md", "Import seguro scores GNN FOX", summary)
    print(json.dumps(summary, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
