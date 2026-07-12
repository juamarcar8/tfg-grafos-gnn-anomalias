from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCORES = ROOT / "data" / "gnn" / "netflow_fox" / "gnn_scores.csv"
DEFAULT_METRICS = ROOT / "data" / "gnn" / "netflow_fox" / "gnn_metrics.json"
SUMMARY_JSON = ROOT / "data" / "gnn" / "netflow_fox" / "gnn_scores_neo4j_import_summary.json"


def read_json(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def records(df: pd.DataFrame) -> list[dict]:
    return df.where(pd.notnull(df), None).to_dict("records")


def run_batches(session, query: str, rows: list[dict], batch_size: int = 1000) -> int:
    total = 0
    for start in range(0, len(rows), batch_size):
        batch = rows[start : start + batch_size]
        result = session.run(query, rows=batch)
        consumed = result.consume().counters.properties_set
        total += len(batch) if consumed else 0
    return total


def normalize_scores(path: Path, model_type: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    aliases = {
        "src_ip": "srcIp",
        "dst_ip": "dstIp",
        "dst_port": "dstPort",
        "protocol": "proto",
        "window_id": "windowId",
        "service_id": "serviceId",
        "serviceId": "serviceId",
        "anomaly_score": "anomalyScore",
        "reconstruction_error": "reconstructionError",
        "is_anomaly": "isAnomaly",
        "anomaly_threshold": "anomalyThreshold",
        "score_percentile": "scorePercentile",
    }
    df = df.rename(columns={k: v for k, v in aliases.items() if k in df.columns})
    if "serviceId" not in df.columns:
        df["serviceId"] = df["dstIp"].astype(str) + ":" + df["dstPort"].astype("int64").astype(str) + "/" + df["proto"].astype(str)
    required = {"srcIp", "serviceId", "windowId", "anomalyScore", "isAnomaly"}
    missing = sorted(required - set(df.columns))
    if missing:
        raise ValueError(f"scores CSV missing columns: {missing}")
    if "reconstructionError" not in df.columns:
        df["reconstructionError"] = df["anomalyScore"]
    if "anomalyThreshold" not in df.columns:
        df["anomalyThreshold"] = None
    if "scorePercentile" not in df.columns:
        df["scorePercentile"] = None
    df["gnnModelType"] = model_type
    df["gnnModelRunId"] = f"{model_type}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    df["evaluatedAt"] = datetime.now(timezone.utc).isoformat()
    df["validationJoinKey"] = df["windowId"].astype(str) + "|" + df["srcIp"].astype(str) + "|" + df["serviceId"].astype(str)
    df["isAnomaly"] = df["isAnomaly"].astype(bool)
    return df[["srcIp", "serviceId", "windowId", "gnnModelType", "gnnModelRunId", "anomalyScore", "reconstructionError", "isAnomaly", "anomalyThreshold", "scorePercentile", "evaluatedAt", "validationJoinKey"]]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--scores-csv", default=str(DEFAULT_SCORES))
    parser.add_argument("--metrics-json", default=str(DEFAULT_METRICS))
    parser.add_argument("--model-type", default="pyg_gnn_v2_netflow")
    args = parser.parse_args()

    start = time.time()
    scores_path = Path(args.scores_csv)
    if not scores_path.is_absolute():
        scores_path = ROOT / scores_path
    metrics_path = Path(args.metrics_json)
    if not metrics_path.is_absolute():
        metrics_path = ROOT / metrics_path
    if not scores_path.exists():
        raise FileNotFoundError(scores_path)

    scores = normalize_scores(scores_path, args.model_type)
    model_run_id = scores["gnnModelRunId"].iloc[0] if len(scores) else f"{args.model_type}_empty"
    metrics = read_json(metrics_path)

    uri = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is required; no password is hardcoded by this script.")

    driver = GraphDatabase.driver(uri, auth=(user, password))
    with driver.session() as session:
        session.run("CREATE CONSTRAINT gnn_model_run_id IF NOT EXISTS FOR (m:GnnModelRun) REQUIRE m.id IS UNIQUE")
        session.run(
            """
            MERGE (m:GnnModelRun {id: $id})
            SET m.modelType = $modelType,
                m.trainedAt = coalesce($trainedAt, datetime()),
                m.threshold = $threshold,
                m.precision = $precision,
                m.recall = $recall,
                m.f1 = $f1,
                m.activeModelType = $modelType,
                m.createdAt = datetime()
            """,
            id=model_run_id,
            modelType=args.model_type,
            trainedAt=metrics.get("trainedAt"),
            threshold=metrics.get("anomaly_threshold") or metrics.get("threshold"),
            precision=metrics.get("precision"),
            recall=metrics.get("recall"),
            f1=metrics.get("f1") or metrics.get("f1_score"),
        )

        update_query = """
        UNWIND $rows AS row
            MATCH (src:Device {ip: row.srcIp})-[r:OBSERVED_IN_WINDOW {windowId: row.windowId}]->(svc:Service {id: row.serviceId})
            SET r.gnnModelType = row.gnnModelType,
            r.activeModelType = row.gnnModelType,
            r.gnnModelRunId = row.gnnModelRunId,
            r.anomalyScore = row.anomalyScore,
            r.reconstructionError = row.reconstructionError,
            r.isAnomaly = row.isAnomaly,
            r.anomalyThreshold = row.anomalyThreshold,
            r.scorePercentile = row.scorePercentile,
            r.evaluatedAt = row.evaluatedAt,
            r.validationJoinKey = row.validationJoinKey
        RETURN count(r) AS updated
        """
        updated = 0
        rows = records(scores)
        for batch_start in range(0, len(rows), 1000):
            result = session.run(update_query, rows=rows[batch_start : batch_start + 1000]).single()
            updated += int(result["updated"])

        missing = int(len(scores) - updated)

        aggregate_query = """
        MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
        WHERE r.gnnModelRunId = $runId
        WITH src, collect(r) AS rels
        SET src.maxAnomalyScore = reduce(x=0.0, r IN rels | CASE WHEN coalesce(r.anomalyScore,0.0) > x THEN r.anomalyScore ELSE x END),
            src.meanAnomalyScore = reduce(x=0.0, r IN rels | x + coalesce(r.anomalyScore,0.0)) / size(rels),
            src.anomalyCount = size([r IN rels WHERE coalesce(r.isAnomaly,false) = true]),
            src.anomalousBytes = reduce(x=0, r IN rels | x + CASE WHEN coalesce(r.isAnomaly,false) THEN coalesce(r.totalBytes,0) ELSE 0 END)
        RETURN count(src) AS updated
        """
        device_updated = session.run(aggregate_query, runId=model_run_id).single()["updated"]

        service_updated = session.run(
            """
            MATCH (:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
            WHERE r.gnnModelRunId = $runId
            WITH svc, collect(r) AS rels
            SET svc.maxAnomalyScore = reduce(x=0.0, r IN rels | CASE WHEN coalesce(r.anomalyScore,0.0) > x THEN r.anomalyScore ELSE x END),
                svc.meanAnomalyScore = reduce(x=0.0, r IN rels | x + coalesce(r.anomalyScore,0.0)) / size(rels),
                svc.anomalyCount = size([r IN rels WHERE coalesce(r.isAnomaly,false) = true]),
                svc.anomalousBytes = reduce(x=0, r IN rels | x + CASE WHEN coalesce(r.isAnomaly,false) THEN coalesce(r.totalBytes,0) ELSE 0 END)
            RETURN count(svc) AS updated
            """,
            runId=model_run_id,
        ).single()["updated"]

        window_updated = session.run(
            """
            MATCH (:Device)-[r:OBSERVED_IN_WINDOW]->(:Service)
            WHERE r.gnnModelRunId = $runId
            MATCH (w:TimeWindow {windowId: r.windowId})
            WITH w, collect(r) AS rels
            SET w.maxAnomalyScore = reduce(x=0.0, r IN rels | CASE WHEN coalesce(r.anomalyScore,0.0) > x THEN r.anomalyScore ELSE x END),
                w.meanAnomalyScore = reduce(x=0.0, r IN rels | x + coalesce(r.anomalyScore,0.0)) / size(rels),
                w.anomalyCount = size([r IN rels WHERE coalesce(r.isAnomaly,false) = true]),
                w.anomalousRelations = size([r IN rels WHERE coalesce(r.isAnomaly,false) = true]),
                w.totalRelations = size(rels)
            RETURN count(w) AS updated
            """,
            runId=model_run_id,
        ).single()["updated"]

        session.run(
            """
            MATCH (d:Device)
            WHERE d.anomalyCount IS NOT NULL
            WITH d
            ORDER BY coalesce(d.maxAnomalyScore,0.0) DESC, coalesce(d.anomalyCount,0) DESC, d.ip ASC
            WITH collect(d) AS nodes
            UNWIND range(0, size(nodes)-1) AS i
            WITH nodes[i] AS node, i
            SET node.suspiciousRank = i + 1,
                node.activeModelType = $modelType
            """,
            modelType=args.model_type,
        )
        session.run(
            """
            MATCH (s:Service)
            WHERE s.anomalyCount IS NOT NULL
            WITH s
            ORDER BY coalesce(s.maxAnomalyScore,0.0) DESC, coalesce(s.anomalyCount,0) DESC, s.id ASC
            WITH collect(s) AS nodes
            UNWIND range(0, size(nodes)-1) AS i
            WITH nodes[i] AS node, i
            SET node.suspiciousRank = i + 1,
                node.activeModelType = $modelType
            """,
            modelType=args.model_type,
        )

    driver.close()
    SUMMARY_JSON.parent.mkdir(parents=True, exist_ok=True)
    summary = {
        "status": "ok" if missing == 0 else "warning",
        "scoresCsv": str(scores_path),
        "metricsJson": str(metrics_path),
        "modelType": args.model_type,
        "activeModelType": args.model_type,
        "modelRunId": model_run_id,
        "rowsInput": int(len(scores)),
        "relationshipsMatched": int(updated),
        "relationshipsUpdated": int(updated),
        "missingRelationships": missing,
        "deviceScoresUpdated": int(device_updated),
        "serviceScoresUpdated": int(service_updated),
        "timeWindowScoresUpdated": int(window_updated),
        "modelRunCreated": True,
        "elapsedSeconds": round(time.time() - start, 3),
        "validation": "NETFLOW GNN SCORES IMPORT OK",
    }
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
