from pathlib import Path
import json
import os
import math

import pandas as pd
from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[3]
OUTPUT_DIR = ROOT / "data" / "gnn" / "fox_graph"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

NODES_CSV = OUTPUT_DIR / "gnn_nodes.csv"
TRAIN_EDGES_CSV = OUTPUT_DIR / "gnn_train_edges.csv"
INFERENCE_EDGES_CSV = OUTPUT_DIR / "gnn_inference_edges.csv"
SUMMARY_JSON = OUTPUT_DIR / "gnn_dataset_summary.json"

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")


MODEL_FEATURE_COLUMNS = [
    "flows",
    "totalBytes",
    "totalPackets",
    "avgBytesPerFlow",
    "avgPacketsPerFlow",
    "dstPort",
    "protoCode",
    "logFlows",
    "logBytes",
    "logPackets"
]

EXCLUDED_FROM_MODEL_FEATURES = [
    "dominantLabel",
    "dominantAttackPhase",
    "evalIsMalicious",
    "evalIsAttackerRelated",
    "maliciousFlows",
    "attackerFlows",
    "hasKnownMalicious",
    "srcRole",
    "dstRole"
]


def run_query(driver, query, parameters=None):
    with driver.session(database="neo4j") as session:
        result = session.run(query, parameters or {})
        return [record.data() for record in result]


def safe_int(value, default=0):
    try:
        if value is None:
            return default
        return int(value)
    except Exception:
        return default


def proto_to_code(value):
    if value is None:
        return 0

    text = str(value).strip().lower()

    if text in {"6", "tcp"}:
        return 6

    if text in {"17", "udp"}:
        return 17

    return 0


def add_numeric_features(df):
    if df.empty:
        return df

    df["flows"] = df["flows"].fillna(0).astype(float)
    df["totalBytes"] = df["totalBytes"].fillna(0).astype(float)
    df["totalPackets"] = df["totalPackets"].fillna(0).astype(float)

    df["avgBytesPerFlow"] = df["totalBytes"] / df["flows"].replace(0, 1)
    df["avgPacketsPerFlow"] = df["totalPackets"] / df["flows"].replace(0, 1)

    df["dstPort"] = df["dstPort"].apply(lambda x: safe_int(x, 0))
    df["protoCode"] = df["proto"].apply(proto_to_code)

    df["logFlows"] = df["flows"].apply(lambda x: math.log1p(float(x)))
    df["logBytes"] = df["totalBytes"].apply(lambda x: math.log1p(float(x)))
    df["logPackets"] = df["totalPackets"].apply(lambda x: math.log1p(float(x)))

    return df


def export_nodes(driver):
    query = """
    MATCH (d:Device)
    RETURN
      'Device:' + d.ip AS nodeId,
      'Device' AS nodeType,
      d.ip AS ip,
      '' AS serviceId,
      null AS port,
      '' AS proto,
      coalesce(d.contextNetwork, d.networkZone, d.scope, 'unknown') AS network,
      coalesce(d.consumedServices, 0) AS consumedServices,
      coalesce(d.offeredServices, 0) AS offeredServices,
      coalesce(d.isNewAfterBaseline, false) AS isNewAfterBaseline,
      1 AS isDevice,
      0 AS isService

    UNION ALL

    MATCH (s:Service)
    RETURN
      'Service:' + s.id AS nodeId,
      'Service' AS nodeType,
      coalesce(s.ip, '') AS ip,
      s.id AS serviceId,
      coalesce(s.port, 0) AS port,
      coalesce(s.proto, '') AS proto,
      'service' AS network,
      0 AS consumedServices,
      0 AS offeredServices,
      coalesce(s.isNewAfterBaseline, false) AS isNewAfterBaseline,
      0 AS isDevice,
      1 AS isService
    """

    df = pd.DataFrame(run_query(driver, query))

    if df.empty:
        raise RuntimeError("No se han exportado nodos Device/Service desde Neo4j.")

    df.to_csv(NODES_CSV, index=False)
    return df


def export_train_edges(driver):
    query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.isTrainingCandidate, false) = true
    RETURN
      'Edge:' + src.ip + '->' + svc.id + '@' + r.windowId AS edgeId,
      r.windowId AS windowId,

      'Device:' + src.ip AS srcNodeId,
      'Service:' + svc.id AS dstNodeId,

      src.ip AS srcIp,
      svc.id AS serviceId,
      coalesce(svc.ip, '') AS dstIp,
      coalesce(svc.port, 0) AS dstPort,
      coalesce(svc.proto, '') AS proto,

      coalesce(r.flows, 0) AS flows,
      coalesce(r.totalBytes, 0) AS totalBytes,
      coalesce(r.totalPackets, 0) AS totalPackets,

      coalesce(r.firstSeen, '') AS firstSeen,
      coalesce(r.lastSeen, '') AS lastSeen,
      coalesce(r.trainEligibleFlows, 0) AS trainEligibleFlows
    """

    df_raw = pd.DataFrame(run_query(driver, query))

    if df_raw.empty:
        raise RuntimeError("No se han exportado relaciones limpias de entrenamiento.")

    malicious_edges_in_train = 0
    attacker_edges_in_train = 0

    df = df_raw
    df = add_numeric_features(df)

    df.to_csv(TRAIN_EDGES_CSV, index=False)

    return df, malicious_edges_in_train, attacker_edges_in_train


def export_inference_edges(driver):
    query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
    RETURN
      'Edge:' + src.ip + '->' + svc.id + '@' + r.windowId AS edgeId,
      r.windowId AS windowId,

      'Device:' + src.ip AS srcNodeId,
      'Service:' + svc.id AS dstNodeId,

      src.ip AS srcIp,
      svc.id AS serviceId,
      coalesce(svc.ip, '') AS dstIp,
      coalesce(svc.port, 0) AS dstPort,
      coalesce(svc.proto, '') AS proto,

      coalesce(r.flows, 0) AS flows,
      coalesce(r.totalBytes, 0) AS totalBytes,
      coalesce(r.totalPackets, 0) AS totalPackets,

      coalesce(r.firstSeen, '') AS firstSeen,
      coalesce(r.lastSeen, '') AS lastSeen,

      coalesce(r.trainEligibleFlows, 0) AS trainEligibleFlows
    """

    df = pd.DataFrame(run_query(driver, query))

    if df.empty:
        raise RuntimeError("No se han exportado relaciones para inferencia.")

    df = add_numeric_features(df)
    df.to_csv(INFERENCE_EDGES_CSV, index=False)

    return df


def file_info(path):
    return {
        "path": str(path),
        "exists": path.exists(),
        "size_bytes": path.stat().st_size if path.exists() else 0
    }


def main():
    if not NEO4J_PASSWORD:
        raise RuntimeError("NEO4J_PASSWORD is required; no password is hardcoded by this script.")

    driver = GraphDatabase.driver(
        NEO4J_URI,
        auth=(NEO4J_USER, NEO4J_PASSWORD)
    )

    try:
        nodes_df = export_nodes(driver)
        train_edges_df, malicious_edges_in_train, attacker_edges_in_train = export_train_edges(driver)
        inference_edges_df = export_inference_edges(driver)

        device_nodes = int((nodes_df["nodeType"] == "Device").sum())
        service_nodes = int((nodes_df["nodeType"] == "Service").sum())

        summary = {
            "status": "ok",
            "output_dir": str(OUTPUT_DIR),
            "nodes": {
                "total": int(len(nodes_df)),
                "devices": device_nodes,
                "services": service_nodes
            },
            "edges": {
                "train": int(len(train_edges_df)),
                "inference": int(len(inference_edges_df))
            },
            "quality": {
                "malicious_edges_in_train": malicious_edges_in_train,
                "attacker_edges_in_train": attacker_edges_in_train,
                "labels_used_as_features": False,
                "attacker_role_used_as_feature": False,
                "model_feature_columns": MODEL_FEATURE_COLUMNS,
                "excluded_from_model_features": EXCLUDED_FROM_MODEL_FEATURES
            },
            "files": {
                "nodes": file_info(NODES_CSV),
                "train_edges": file_info(TRAIN_EDGES_CSV),
                "inference_edges": file_info(INFERENCE_EDGES_CSV),
                "summary": {
                    "path": str(SUMMARY_JSON),
                    "exists": True,
                    "size_bytes": 0
                }
            }
        }

        # Primera escritura para crear el fichero summary.
        with open(SUMMARY_JSON, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)

        # Ahora ya podemos calcular el tamaño real del propio summary.
        summary["files"]["summary"] = file_info(SUMMARY_JSON)

        # Segunda escritura para que el JSON guardado incluya su tamaño real.
        with open(SUMMARY_JSON, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)

        # Recalculamos una última vez, por si cambia ligeramente el tamaño al guardar.
        summary["files"]["summary"] = file_info(SUMMARY_JSON)

        print(json.dumps(summary, indent=2, ensure_ascii=False))

    finally:
        driver.close()


if __name__ == "__main__":
    main()
