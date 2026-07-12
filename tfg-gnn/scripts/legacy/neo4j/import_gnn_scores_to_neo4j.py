from pathlib import Path
from datetime import datetime, timezone
import argparse
import json
import os
import time

import numpy as np
import pandas as pd
from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[3]
GNN_GRAPH_DIR = ROOT / "data" / "gnn" / "fox_graph"

BASELINE_SCORES_CSV = GNN_GRAPH_DIR / "gnn_anomaly_scores.csv"
BASELINE_INFERENCE_SUMMARY_JSON = GNN_GRAPH_DIR / "gnn_inference_summary.json"
PYG_SCORES_CSV = GNN_GRAPH_DIR / "pyg_gnn_v1_anomaly_scores.csv"
PYG_INFERENCE_SUMMARY_JSON = GNN_GRAPH_DIR / "pyg_gnn_v1_inference_summary.json"
PYG_V2_SCORES_CSV = GNN_GRAPH_DIR / "pyg_gnn_v2_anomaly_scores.csv"
PYG_V2_INFERENCE_SUMMARY_JSON = GNN_GRAPH_DIR / "pyg_gnn_v2_inference_summary.json"
IMPORT_SUMMARY_JSON = GNN_GRAPH_DIR / "gnn_scores_neo4j_import_summary.json"

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")

EXPECTED_ROWS = 101093
BATCH_SIZE = 5000

MODEL_CONFIGS = {
    "edge_autoencoder_baseline": {
        "scores_csv": BASELINE_SCORES_CSV,
        "summary_json": BASELINE_INFERENCE_SUMMARY_JSON,
        "model_type": "edge_autoencoder_baseline",
        "model_version": "edge_autoencoder_baseline_v1",
        "expected_anomaly_rows": 7962,
    },
    "pyg_gnn_v1": {
        "scores_csv": PYG_SCORES_CSV,
        "summary_json": PYG_INFERENCE_SUMMARY_JSON,
        "model_type": "pyg_gnn_v1",
        "model_version": "pyg_gnn_v1",
        "expected_anomaly_rows": None,
    },
    "pyg_gnn_v2": {
        "scores_csv": PYG_V2_SCORES_CSV,
        "summary_json": PYG_V2_INFERENCE_SUMMARY_JSON,
        "model_type": "pyg_gnn_v2",
        "model_version": "pyg_gnn_v2",
        "expected_anomaly_rows": None,
    },
}

REQUIRED_COLUMNS = [
    "windowId",
    "srcIp",
    "serviceId",
    "reconstructionError",
    "anomalyThreshold",
    "anomalyScore",
    "isAnomaly",
]


def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def file_info(path):
    return {
        "path": str(path),
        "exists": path.exists(),
        "size_bytes": path.stat().st_size if path.exists() else 0,
    }


def parse_bool(value):
    if isinstance(value, bool):
        return value
    if value is None or pd.isna(value):
        return False
    return str(value).strip().lower() in {"true", "1", "yes", "y", "si", "sí"}


def to_records(df):
    return json.loads(df.to_json(orient="records"))


def run_batches(session, query, records, batch_size, label):
    totals = {
        "rows": 0,
        "matched": 0,
        "missing": 0,
        "anomalies": 0,
    }
    total = len(records)

    for start in range(0, total, batch_size):
        batch = records[start:start + batch_size]
        record = session.run(query, rows=batch).single()
        data = record.data() if record else {}
        rows_in_batch = len(batch)
        matched = int(data.get("matched", 0))
        anomalies = data.get("anomalies", 0)

        totals["rows"] += rows_in_batch
        totals["matched"] += matched
        totals["missing"] += rows_in_batch - matched
        totals["anomalies"] += int(anomalies or 0)

        end = min(start + batch_size, total)
        print(f"{label}: {end}/{total}")

    return totals


def validate_input_files(config):
    missing = [
        str(path)
        for path in [config["scores_csv"], config["summary_json"]]
        if not path.exists()
    ]
    if missing:
        raise FileNotFoundError(f"Faltan artefactos de inferencia: {missing}")


def summary_total_rows(summary):
    return summary.get("totalRows", summary.get("rowsScored"))


def prepare_scores_dataframe(inference_summary, config):
    scores_csv = config["scores_csv"]
    print(f"Reading scores CSV: {scores_csv}")
    df = pd.read_csv(scores_csv)

    missing_columns = [column for column in REQUIRED_COLUMNS if column not in df.columns]
    if missing_columns:
        raise RuntimeError(f"Faltan columnas requeridas en scores CSV: {missing_columns}")

    rows_input = int(len(df))
    if rows_input != EXPECTED_ROWS:
        raise RuntimeError(f"rowsInput incorrecto. Esperado={EXPECTED_ROWS}, obtenido={rows_input}")

    summary_rows = summary_total_rows(inference_summary)
    if int(summary_rows or -1) != EXPECTED_ROWS:
        raise RuntimeError(
            "El summary de inferencia no coincide en totalRows/rowsScored. "
            f"Esperado={EXPECTED_ROWS}, obtenido={summary_rows}"
        )

    for column in ["reconstructionError", "anomalyThreshold", "anomalyScore"]:
        df[column] = pd.to_numeric(df[column], errors="coerce")

    if not np.isfinite(df[["reconstructionError", "anomalyThreshold", "anomalyScore"]].to_numpy()).all():
        raise RuntimeError("Hay valores NaN o infinitos en columnas GNN numéricas.")

    df["isAnomaly"] = df["isAnomaly"].apply(parse_bool)
    anomaly_rows = int(df["isAnomaly"].sum())

    expected_anomaly_rows = config.get("expected_anomaly_rows")
    if expected_anomaly_rows is not None and anomaly_rows != int(expected_anomaly_rows):
        raise RuntimeError(
            f"anomalyRows incorrecto. Esperado={expected_anomaly_rows}, obtenido={anomaly_rows}"
        )

    summary_anomaly_rows = inference_summary.get("anomalyRows")
    if summary_anomaly_rows is not None and int(summary_anomaly_rows) != anomaly_rows:
        raise RuntimeError(
            "El summary de inferencia no coincide en anomalyRows. "
            f"summary={summary_anomaly_rows}, csv={anomaly_rows}"
        )

    model_version = str(inference_summary.get("modelVersion") or config["model_version"])
    model_type = str(inference_summary.get("modelType") or config["model_type"])
    scored_at = datetime.fromtimestamp(scores_csv.stat().st_mtime, tz=timezone.utc).isoformat()
    imported_at = datetime.now(timezone.utc).isoformat()

    import_df = pd.DataFrame(
        {
            "srcIp": df["srcIp"].astype(str),
            "serviceId": df["serviceId"].astype(str),
            "windowId": df["windowId"].astype(str),
            "gnnReconstructionError": df["reconstructionError"].astype(float),
            "gnnAnomalyThreshold": df["anomalyThreshold"].astype(float),
            "gnnAnomalyScore": df["anomalyScore"].astype(float),
            "gnnIsAnomaly": df["isAnomaly"].astype(bool),
            "gnnModelVersion": model_version,
            "gnnModelType": model_type,
            "gnnScoredAt": scored_at,
            "gnnImportedAt": imported_at,
        }
    )

    return df, import_df, model_type, model_version, imported_at


def prepare_window_metrics(df, model_type, model_version, imported_at):
    grouped = df.groupby("windowId", dropna=False)
    windows = grouped.agg(
        gnnScoredRelationships=("windowId", "count"),
        gnnAnomalyCount=("isAnomaly", "sum"),
        gnnMaxAnomalyScore=("anomalyScore", "max"),
        gnnMeanAnomalyScore=("anomalyScore", "mean"),
    ).reset_index()

    windows["windowId"] = windows["windowId"].astype(str)
    windows["gnnScoredRelationships"] = windows["gnnScoredRelationships"].astype(int)
    windows["gnnAnomalyCount"] = windows["gnnAnomalyCount"].astype(int)
    windows["gnnMaxAnomalyScore"] = windows["gnnMaxAnomalyScore"].astype(float)
    windows["gnnMeanAnomalyScore"] = windows["gnnMeanAnomalyScore"].astype(float)
    windows["gnnHasAnomaly"] = windows["gnnAnomalyCount"] > 0
    windows["gnnModelType"] = model_type
    windows["gnnModelVersion"] = model_version
    windows["gnnImportedAt"] = imported_at
    return windows


def get_existing_score_counts(session):
    query = """
    MATCH ()-[r:OBSERVED_IN_WINDOW]->()
    RETURN
      count(r) AS total,
      sum(CASE WHEN r.gnnAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS genericScored,
      sum(CASE WHEN r.baselineAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS baselineScored,
      sum(CASE WHEN r.pygGnnAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygScored,
      sum(CASE WHEN r.pygGnnV2AnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygV2Scored
    """
    record = session.run(query).single()
    return record.data() if record else {}


def import_relationship_scores(session, records, model_type):
    if model_type == "pyg_gnn_v2":
        query = """
        UNWIND $rows AS row
        MATCH (src:Device {ip: row.srcIp})
          -[r:OBSERVED_IN_WINDOW {windowId: row.windowId}]->
          (svc:Service {id: row.serviceId})
        SET
          r.pygGnnV2ReconstructionError = row.gnnReconstructionError,
          r.pygGnnV2AnomalyThreshold = row.gnnAnomalyThreshold,
          r.pygGnnV2AnomalyScore = row.gnnAnomalyScore,
          r.pygGnnV2IsAnomaly = row.gnnIsAnomaly,
          r.pygGnnV2ModelType = row.gnnModelType,
          r.pygGnnV2ModelVersion = row.gnnModelVersion,

          r.gnnReconstructionError = row.gnnReconstructionError,
          r.gnnAnomalyThreshold = row.gnnAnomalyThreshold,
          r.gnnAnomalyScore = row.gnnAnomalyScore,
          r.gnnIsAnomaly = row.gnnIsAnomaly,
          r.gnnModelType = row.gnnModelType,
          r.gnnModelVersion = row.gnnModelVersion,
          r.gnnScoredAt = row.gnnScoredAt,
          r.gnnImportedAt = row.gnnImportedAt
        RETURN
          count(r) AS matched,
          sum(CASE WHEN row.gnnIsAnomaly = true THEN 1 ELSE 0 END) AS anomalies
        """
    elif model_type == "pyg_gnn_v1":
        query = """
        UNWIND $rows AS row
        MATCH (src:Device {ip: row.srcIp})
          -[r:OBSERVED_IN_WINDOW {windowId: row.windowId}]->
          (svc:Service {id: row.serviceId})
        SET
          r.baselineReconstructionError =
            CASE WHEN r.baselineReconstructionError IS NULL AND r.gnnReconstructionError IS NOT NULL
            THEN r.gnnReconstructionError ELSE r.baselineReconstructionError END,
          r.baselineAnomalyThreshold =
            CASE WHEN r.baselineAnomalyThreshold IS NULL AND r.gnnAnomalyThreshold IS NOT NULL
            THEN r.gnnAnomalyThreshold ELSE r.baselineAnomalyThreshold END,
          r.baselineAnomalyScore =
            CASE WHEN r.baselineAnomalyScore IS NULL AND r.gnnAnomalyScore IS NOT NULL
            THEN r.gnnAnomalyScore ELSE r.baselineAnomalyScore END,
          r.baselineIsAnomaly =
            CASE WHEN r.baselineIsAnomaly IS NULL AND r.gnnIsAnomaly IS NOT NULL
            THEN r.gnnIsAnomaly ELSE r.baselineIsAnomaly END,
          r.baselineModelType =
            CASE WHEN r.baselineModelType IS NULL AND r.gnnAnomalyScore IS NOT NULL
            THEN 'edge_autoencoder_baseline' ELSE r.baselineModelType END,

          r.pygGnnReconstructionError = row.gnnReconstructionError,
          r.pygGnnAnomalyThreshold = row.gnnAnomalyThreshold,
          r.pygGnnAnomalyScore = row.gnnAnomalyScore,
          r.pygGnnIsAnomaly = row.gnnIsAnomaly,
          r.pygGnnModelType = row.gnnModelType,
          r.pygGnnModelVersion = row.gnnModelVersion,

          r.gnnReconstructionError = row.gnnReconstructionError,
          r.gnnAnomalyThreshold = row.gnnAnomalyThreshold,
          r.gnnAnomalyScore = row.gnnAnomalyScore,
          r.gnnIsAnomaly = row.gnnIsAnomaly,
          r.gnnModelType = row.gnnModelType,
          r.gnnModelVersion = row.gnnModelVersion,
          r.gnnScoredAt = row.gnnScoredAt,
          r.gnnImportedAt = row.gnnImportedAt
        RETURN
          count(r) AS matched,
          sum(CASE WHEN row.gnnIsAnomaly = true THEN 1 ELSE 0 END) AS anomalies
        """
    else:
        query = """
        UNWIND $rows AS row
        MATCH (src:Device {ip: row.srcIp})
          -[r:OBSERVED_IN_WINDOW {windowId: row.windowId}]->
          (svc:Service {id: row.serviceId})
        SET
          r.baselineReconstructionError = row.gnnReconstructionError,
          r.baselineAnomalyThreshold = row.gnnAnomalyThreshold,
          r.baselineAnomalyScore = row.gnnAnomalyScore,
          r.baselineIsAnomaly = row.gnnIsAnomaly,
          r.baselineModelType = row.gnnModelType,
          r.baselineModelVersion = row.gnnModelVersion,

          r.gnnReconstructionError = row.gnnReconstructionError,
          r.gnnAnomalyThreshold = row.gnnAnomalyThreshold,
          r.gnnAnomalyScore = row.gnnAnomalyScore,
          r.gnnIsAnomaly = row.gnnIsAnomaly,
          r.gnnModelType = row.gnnModelType,
          r.gnnModelVersion = row.gnnModelVersion,
          r.gnnScoredAt = row.gnnScoredAt,
          r.gnnImportedAt = row.gnnImportedAt
        RETURN
          count(r) AS matched,
          sum(CASE WHEN row.gnnIsAnomaly = true THEN 1 ELSE 0 END) AS anomalies
        """

    return run_batches(
        session=session,
        query=query,
        records=records,
        batch_size=BATCH_SIZE,
        label=f"OBSERVED_IN_WINDOW scores {model_type}",
    )


def import_window_metrics(session, records):
    query = """
    UNWIND $rows AS row
    MATCH (w:TimeWindow {windowId: row.windowId})
    SET
      w.gnnScoredRelationships = row.gnnScoredRelationships,
      w.gnnAnomalyCount = row.gnnAnomalyCount,
      w.gnnMaxAnomalyScore = row.gnnMaxAnomalyScore,
      w.gnnMeanAnomalyScore = row.gnnMeanAnomalyScore,
      w.gnnHasAnomaly = row.gnnHasAnomaly,
      w.gnnModelType = row.gnnModelType,
      w.gnnModelVersion = row.gnnModelVersion,
      w.gnnImportedAt = row.gnnImportedAt
    RETURN
      count(w) AS matched,
      sum(CASE WHEN row.gnnHasAnomaly = true THEN 1 ELSE 0 END) AS anomalies
    """
    return run_batches(
        session=session,
        query=query,
        records=records,
        batch_size=BATCH_SIZE,
        label="TimeWindow GNN metrics",
    )


def get_neo4j_validation(session):
    query = """
    MATCH ()-[r:OBSERVED_IN_WINDOW]->()
    WITH
      count(r) AS totalObserved,
      sum(CASE WHEN r.gnnReconstructionError IS NOT NULL THEN 1 ELSE 0 END) AS scoredRelationships,
      sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelationships,
      sum(CASE WHEN r.baselineAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS baselineScored,
      sum(CASE WHEN r.pygGnnAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygScored,
      sum(CASE WHEN r.pygGnnAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygV1Scored,
      sum(CASE WHEN r.pygGnnV2AnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygV2Scored,
      sum(CASE WHEN coalesce(r.gnnModelType, '') = 'pyg_gnn_v1' THEN 1 ELSE 0 END) AS activePygScored,
      sum(CASE WHEN coalesce(r.gnnModelType, '') = 'pyg_gnn_v2' THEN 1 ELSE 0 END) AS activePygV2Scored,
      max(r.gnnAnomalyScore) AS maxAnomalyScore,
      avg(r.gnnAnomalyScore) AS meanAnomalyScore
    MATCH (w:TimeWindow)
    WITH
      totalObserved,
      scoredRelationships,
      anomalyRelationships,
      baselineScored,
      pygScored,
      pygV1Scored,
      pygV2Scored,
      activePygScored,
      activePygV2Scored,
      maxAnomalyScore,
      meanAnomalyScore,
      count(w) AS totalWindows,
      sum(CASE WHEN w.gnnScoredRelationships IS NOT NULL THEN 1 ELSE 0 END) AS scoredWindows,
      sum(CASE WHEN coalesce(w.gnnHasAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyWindows
    RETURN
      totalObserved,
      scoredRelationships,
      anomalyRelationships,
      baselineScored,
      pygScored,
      pygV1Scored,
      pygV2Scored,
      activePygScored,
      activePygV2Scored,
      maxAnomalyScore,
      meanAnomalyScore,
      totalWindows,
      scoredWindows,
      anomalyWindows
    """
    record = session.run(query).single()
    return record.data() if record else {}


def validate_import(summary):
    rows_input = int(summary["rowsInput"])
    anomaly_rows = int(summary["anomalyRelationshipsUpdated"])
    checks = [
        ("rowsInput", rows_input, EXPECTED_ROWS),
        ("relationshipsUpdated", summary["relationshipsUpdated"], rows_input),
        ("missingRelationships", summary["missingRelationships"], 0),
    ]
    for name, actual, expected in checks:
        if int(actual) != int(expected):
            raise RuntimeError(f"{name} incorrecto. Esperado={expected}, obtenido={actual}")

    validation = summary.get("neo4jValidation", {})
    if int(validation.get("scoredRelationships", -1)) != rows_input:
        raise RuntimeError(
            "scoredRelationships incorrecto en Neo4j. "
            f"Esperado={rows_input}, obtenido={validation.get('scoredRelationships')}"
        )
    if int(validation.get("anomalyRelationships", -1)) != anomaly_rows:
        raise RuntimeError(
            "anomalyRelationships incorrecto en Neo4j. "
            f"Esperado={anomaly_rows}, obtenido={validation.get('anomalyRelationships')}"
        )
    if int(validation.get("scoredWindows", 0)) <= 0:
        raise RuntimeError("scoredWindows debe ser > 0.")


def parse_args():
    parser = argparse.ArgumentParser(description="Importa scores GNN a Neo4j sin crear relaciones nuevas.")
    parser.add_argument(
        "--model-type",
        choices=sorted(MODEL_CONFIGS),
        default="edge_autoencoder_baseline",
    )
    return parser.parse_args()


def main():
    start = time.time()
    args = parse_args()
    config = MODEL_CONFIGS[args.model_type]
    validate_input_files(config)

    inference_summary = read_json(config["summary_json"])
    source_df, import_df, model_type, model_version, imported_at = prepare_scores_dataframe(inference_summary, config)
    window_metrics = prepare_window_metrics(source_df, model_type, model_version, imported_at)

    relationship_records = to_records(import_df)
    window_records = to_records(window_metrics)

    if not NEO4J_PASSWORD:
        raise RuntimeError("NEO4J_PASSWORD is required; no password is hardcoded by this script.")

    driver = GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))
    try:
        driver.verify_connectivity()
        with driver.session() as session:
            before_counts = get_existing_score_counts(session)
            relationship_import = import_relationship_scores(session, relationship_records, model_type)
            window_import = import_window_metrics(session, window_records)
            neo4j_validation = get_neo4j_validation(session)
    finally:
        driver.close()

    elapsed = round(time.time() - start, 2)
    baseline_preexisting = int(before_counts.get("genericScored") or 0) > 0 or int(before_counts.get("baselineScored") or 0) > 0
    pyg_v1_preexisting = int(before_counts.get("pygScored") or 0) > 0
    summary = {
        "status": "ok",
        "inputCsv": str(config["scores_csv"]),
        "modelType": model_type,
        "activeModelType": model_type,
        "modelVersion": model_version,
        "rowsInput": int(len(source_df)),
        "relationshipsUpdated": int(relationship_import["matched"]),
        "anomalyRelationshipsUpdated": int(relationship_import["anomalies"]),
        "anomalyRows": int(relationship_import["anomalies"]),
        "missingRelationships": int(relationship_import["missing"]),
        "windowsUpdated": int(window_import["matched"]),
        "missingWindows": int(window_import["missing"]),
        "anomalyWindows": int(window_import["anomalies"]),
        "maxAnomalyScore": float(source_df["anomalyScore"].max()),
        "meanAnomalyScore": float(source_df["anomalyScore"].mean()),
        "baselinePreserved": bool(model_type in {"pyg_gnn_v1", "pyg_gnn_v2"} and baseline_preexisting),
        "pygV1Preserved": bool(model_type == "pyg_gnn_v2" and pyg_v1_preexisting),
        "importedPygScores": bool(model_type == "pyg_gnn_v1"),
        "importedPygV2Scores": bool(model_type == "pyg_gnn_v2"),
        "importedAt": imported_at,
        "elapsedSeconds": elapsed,
        "neo4jValidation": neo4j_validation,
        "artifacts": {
            "input_scores": file_info(config["scores_csv"]),
            "inference_summary": file_info(config["summary_json"]),
            "gnn_scores_neo4j_import_summary": {
                "path": str(IMPORT_SUMMARY_JSON),
                "exists": False,
                "size_bytes": 0,
            },
        },
        "validation": "GNN SCORES IMPORT OK",
    }
    validate_import(summary)

    write_json(IMPORT_SUMMARY_JSON, summary)
    summary["artifacts"]["gnn_scores_neo4j_import_summary"] = file_info(IMPORT_SUMMARY_JSON)
    write_json(IMPORT_SUMMARY_JSON, summary)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
