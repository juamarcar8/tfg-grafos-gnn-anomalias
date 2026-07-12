from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import pandas as pd
from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = ROOT / "data" / "processed" / "fox" / "netflow_fox.csv"
OUT_DIR = ROOT / "data" / "neo4j"
SUMMARY_JSON = OUT_DIR / "import_netflow_windows_summary.json"

GROUND_TRUTH_KEYS = {
    "role",
    "network",
    "label",
    "attack_phase",
    "is_malicious",
    "is_attacker_flow",
    "maliciousFlows",
    "attackerFlows",
    "dominantLabel",
    "dominantAttackPhase",
    "timelinePhase",
    "evalIsMalicious",
    "evalIsAttackerRelated",
    "hasKnownMalicious",
    "srcRole",
    "dstRole",
    "srcNetwork",
    "dstNetwork",
}


def records(df: pd.DataFrame) -> list[dict]:
    clean = df.where(pd.notnull(df), None)
    return clean.to_dict("records")


def run_batches(session, query: str, rows: list[dict], batch_size: int = 1000) -> int:
    total = 0
    for start in range(0, len(rows), batch_size):
        batch = rows[start : start + batch_size]
        session.run(query, rows=batch)
        total += len(batch)
    return total


def load_and_aggregate(path: Path) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    df = pd.read_csv(path)
    required = {
        "src_ip",
        "dst_ip",
        "dst_port",
        "protocol",
        "window_id",
        "window_start",
        "window_end",
        "flows",
        "total_bytes",
        "total_packets",
        "bytes_src_to_dst",
        "bytes_dst_to_src",
        "packets_src_to_dst",
        "packets_dst_to_src",
        "duration_sec",
        "source_file",
    }
    missing = sorted(required - set(df.columns))
    if missing:
        raise ValueError(f"Input CSV missing columns: {missing}")

    for column in ["flows", "total_bytes", "total_packets", "bytes_src_to_dst", "bytes_dst_to_src", "packets_src_to_dst", "packets_dst_to_src", "duration_sec", "dst_port"]:
        df[column] = pd.to_numeric(df[column], errors="coerce").fillna(0)

    df["serviceId"] = df["dst_ip"].astype(str) + ":" + df["dst_port"].astype("int64").astype(str) + "/" + df["protocol"].astype(str)
    df["relationKey"] = df["src_ip"].astype(str) + "|" + df["serviceId"].astype(str) + "|" + df["window_id"].astype(str)
    df["start"] = df["window_start"]
    df["end"] = df["window_end"]

    windows = (
        df.groupby("window_id", as_index=False)
        .agg(start=("window_start", "min"), end=("window_end", "max"), flows=("flows", "sum"), totalBytes=("total_bytes", "sum"), totalPackets=("total_packets", "sum"))
        .rename(columns={"window_id": "windowId"})
    )

    rels = (
        df.groupby(["src_ip", "dst_ip", "dst_port", "protocol", "serviceId", "window_id"], as_index=False)
        .agg(
            start=("window_start", "min"),
            end=("window_end", "max"),
            flows=("flows", "sum"),
            totalBytes=("total_bytes", "sum"),
            totalPackets=("total_packets", "sum"),
            bytesSrcToDst=("bytes_src_to_dst", "sum"),
            bytesDstToSrc=("bytes_dst_to_src", "sum"),
            packetsSrcToDst=("packets_src_to_dst", "sum"),
            packetsDstToSrc=("packets_dst_to_src", "sum"),
            firstSeen=("start_time", "min"),
            lastSeen=("end_time", "max"),
            durationSum=("duration_sec", "sum"),
            sourceFiles=("source_file", lambda value: sorted(set(map(str, value)))),
            protocols=("protocol", lambda value: sorted(set(map(str, value)))),
        )
        .rename(columns={"src_ip": "srcIp", "dst_ip": "dstIp", "dst_port": "dstPort", "protocol": "proto", "window_id": "windowId"})
    )
    rels["avgBytesPerFlow"] = rels["totalBytes"] / rels["flows"].replace(0, 1)
    rels["avgPacketsPerFlow"] = rels["totalPackets"] / rels["flows"].replace(0, 1)
    rels["relationKey"] = rels["srcIp"].astype(str) + "|" + rels["serviceId"].astype(str) + "|" + rels["windowId"].astype(str)

    global_rels = (
        rels.groupby(["srcIp", "dstIp", "dstPort", "proto", "serviceId"], as_index=False)
        .agg(flows=("flows", "sum"), totalBytes=("totalBytes", "sum"), totalPackets=("totalPackets", "sum"), windows=("windowId", "nunique"), firstSeen=("firstSeen", "min"), lastSeen=("lastSeen", "max"))
    )
    return windows, rels, global_rels


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input-csv", default=str(DEFAULT_INPUT))
    parser.add_argument("--reset-database", action="store_true")
    parser.add_argument("--window-size-seconds", type=int, default=60)
    args = parser.parse_args()

    start_time = time.time()
    input_csv = Path(args.input_csv)
    if not input_csv.is_absolute():
        input_csv = ROOT / input_csv

    windows, rels, global_rels = load_and_aggregate(input_csv)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    uri = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is required; no password is hardcoded by this script.")

    driver = GraphDatabase.driver(uri, auth=(user, password))
    with driver.session() as session:
        if args.reset_database:
            session.run("MATCH (n) DETACH DELETE n")

        session.run("CREATE CONSTRAINT device_ip IF NOT EXISTS FOR (d:Device) REQUIRE d.ip IS UNIQUE")
        session.run("CREATE CONSTRAINT service_id IF NOT EXISTS FOR (s:Service) REQUIRE s.id IS UNIQUE")
        session.run("CREATE CONSTRAINT window_id IF NOT EXISTS FOR (w:TimeWindow) REQUIRE w.windowId IS UNIQUE")

        run_batches(
            session,
            """
            UNWIND $rows AS row
            MERGE (w:TimeWindow {windowId: row.windowId})
            SET w.start = row.start,
                w.end = row.end,
                w.flows = row.flows,
                w.totalBytes = row.totalBytes,
                w.totalPackets = row.totalPackets,
                w.importedFrom = 'netflow_fox.csv'
            """,
            records(windows),
        )

        run_batches(
            session,
            """
            UNWIND $rows AS row
            MERGE (src:Device {ip: row.srcIp})
            MERGE (dst:Device {ip: row.dstIp})
            MERGE (svc:Service {id: row.serviceId})
            SET svc.serviceId = row.serviceId,
                svc.ip = row.dstIp,
                svc.port = row.dstPort,
                svc.proto = row.proto
            MERGE (dst)-[:OFFERS]->(svc)
            MERGE (src)-[r:OBSERVED_IN_WINDOW {windowId: row.windowId}]->(svc)
            SET r.start = row.start,
                r.end = row.end,
                r.flows = row.flows,
                r.totalBytes = row.totalBytes,
                r.totalPackets = row.totalPackets,
                r.bytesSrcToDst = row.bytesSrcToDst,
                r.bytesDstToSrc = row.bytesDstToSrc,
                r.packetsSrcToDst = row.packetsSrcToDst,
                r.packetsDstToSrc = row.packetsDstToSrc,
                r.avgBytesPerFlow = row.avgBytesPerFlow,
                r.avgPacketsPerFlow = row.avgPacketsPerFlow,
                r.firstSeen = row.firstSeen,
                r.lastSeen = row.lastSeen,
                r.durationSum = row.durationSum,
                r.sourceFiles = row.sourceFiles,
                r.protocols = row.protocols,
                r.relationKey = row.relationKey,
                r.importedFrom = 'netflow_fox.csv'
            REMOVE r.dominantLabel,
                r.dominantAttackPhase,
                r.timelinePhase,
                r.evalIsMalicious,
                r.evalIsAttackerRelated,
                r.maliciousFlows,
                r.attackerFlows,
                r.hasKnownMalicious,
                r.srcRole,
                r.dstRole,
                r.srcNetwork,
                r.dstNetwork
            """,
            records(rels),
        )

        run_batches(
            session,
            """
            UNWIND $rows AS row
            MATCH (src:Device {ip: row.srcIp})
            MATCH (svc:Service {id: row.serviceId})
            MERGE (src)-[r:CONSUMES]->(svc)
            SET r.flows = row.flows,
                r.totalBytes = row.totalBytes,
                r.totalPackets = row.totalPackets,
                r.windows = row.windows,
                r.firstSeen = row.firstSeen,
                r.lastSeen = row.lastSeen,
                r.importedFrom = 'netflow_fox.csv'
            """,
            records(global_rels),
        )

        counts = session.run(
            """
            RETURN
              count { MATCH (:Device) } AS devices,
              count { MATCH (:Service) } AS services,
              count { MATCH (:TimeWindow) } AS timeWindows,
              count { MATCH ()-[:OBSERVED_IN_WINDOW]->() } AS observedInWindow,
              count { MATCH ()-[:CONSUMES]->() } AS consumes,
              count { MATCH ()-[:OFFERS]->() } AS offers
            """
        ).single().data()

        session.run(
            """
            MATCH (d:Device)
            REMOVE d.role, d.network, d.contextRole, d.contextNetwork, d.contextSubnet
            """
        )
        session.run(
            """
            MATCH (s:Service)
            REMOVE s.serviceKind, s.serviceScope, s.networkZone, s.contextRole, s.contextNetwork, s.contextSubnet
            """
        )
        session.run(
            """
            MATCH (w:TimeWindow)
            REMOVE w.dominantAttackPhase, w.isAttackWindow, w.hasKnownAttackTime
            """
        )

        gt_prop_count = session.run(
            """
            MATCH ()-[r:OBSERVED_IN_WINDOW]->()
            WITH keys(r) AS ks
            UNWIND ks AS k
            WITH DISTINCT k AS key
            WHERE key IN $keys
            RETURN count(key) AS forbiddenProperties
            """,
            keys=sorted(GROUND_TRUTH_KEYS),
        ).single()["forbiddenProperties"]

    driver.close()

    summary = {
        "status": "ok" if gt_prop_count == 0 else "error",
        "inputCsv": str(input_csv),
        "resetDatabase": bool(args.reset_database),
        "windowSizeSeconds": args.window_size_seconds,
        "devices": counts["devices"],
        "services": counts["services"],
        "timeWindows": counts["timeWindows"],
        "observedInWindow": counts["observedInWindow"],
        "consumes": counts["consumes"],
        "offers": counts["offers"],
        "noGroundTruthPropertiesInNeo4j": gt_prop_count == 0,
        "importedFrom": "netflow_fox.csv",
        "elapsedSeconds": round(time.time() - start_time, 3),
        "validation": "NETFLOW NEO4J IMPORT OK" if gt_prop_count == 0 else "NETFLOW NEO4J IMPORT FAIL",
    }
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    if summary["status"] != "ok":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
