from pathlib import Path
import argparse
import json
import os
import sys
import time

import pandas as pd
from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common.network_scope import classify_ip, classify_service, load_network_scope_config

CSV_PATH = ROOT / "data" / "processed" / "fox" / "tstat_etiquetado.csv"
OUTPUT_DIR = ROOT / "data" / "neo4j"
OUTPUT_SUMMARY = OUTPUT_DIR / "import_time_windows_summary.json"

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")


def to_bool_series(series):
    if series.dtype == bool:
        return series

    return series.astype(str).str.lower().isin(["true", "1", "yes"])


def to_records(df):
    return json.loads(df.to_json(orient="records"))


def run_batches(session, query, records, batch_size, label):
    total = len(records)

    for start in range(0, total, batch_size):
        batch = records[start:start + batch_size]
        session.run(query, rows=batch)

        end = min(start + batch_size, total)
        print(f"{label}: {end}/{total}")


def dominant_value(series):
    counts = series.value_counts(dropna=False)
    if counts.empty:
        return "unknown"
    return str(counts.index[0])


def create_constraints(session):
    queries = [
        """
        CREATE CONSTRAINT device_ip IF NOT EXISTS
        FOR (d:Device)
        REQUIRE d.ip IS UNIQUE
        """,
        """
        CREATE CONSTRAINT service_id IF NOT EXISTS
        FOR (s:Service)
        REQUIRE s.id IS UNIQUE
        """,
        """
        CREATE CONSTRAINT timewindow_id IF NOT EXISTS
        FOR (w:TimeWindow)
        REQUIRE w.windowId IS UNIQUE
        """,
        """
        CREATE INDEX observed_window IF NOT EXISTS
        FOR ()-[r:OBSERVED_IN_WINDOW]-()
        ON (r.windowId)
        """,
    ]

    for query in queries:
        session.run(query)


def reset_database(session):
    print("Deleting existing Neo4j data...")
    session.run("MATCH (n) DETACH DELETE n")


def prepare_dataframe():
    if not CSV_PATH.exists():
        raise FileNotFoundError(f"CSV not found: {CSV_PATH}")

    print(f"Reading CSV: {CSV_PATH}")
    df = pd.read_csv(CSV_PATH)

    for col in ["is_malicious_label", "is_attacker_flow", "isAttackWindow", "train_eligible"]:
        df[col] = to_bool_series(df[col])

    df["timestamp_dt"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df["windowStart_dt"] = pd.to_datetime(df["windowStart"], errors="coerce")
    df["windowEnd_dt"] = pd.to_datetime(df["windowEnd"], errors="coerce")

    df["serviceId"] = (
        df["dst_ip"].astype(str)
        + ":"
        + df["dst_port"].astype(str)
        + "/"
        + df["proto"].astype(str)
    )
    df = ensure_network_scope_columns(df)

    return df


def ensure_network_scope_columns(df):
    required = [
        "srcScope",
        "dstScope",
        "srcNetworkZone",
        "dstNetworkZone",
        "srcContextRole",
        "dstContextRole",
        "srcContextNetwork",
        "dstContextNetwork",
        "srcContextSubnet",
        "dstContextSubnet",
        "srcIsEnterpriseAsset",
        "dstIsEnterpriseAsset",
        "srcIsExternalEndpoint",
        "dstIsExternalEndpoint",
        "srcIsSpecialEndpoint",
        "dstIsSpecialEndpoint",
        "srcClassificationSource",
        "dstClassificationSource",
        "serviceScope",
        "serviceContextNetwork",
        "serviceIsEnterprise",
        "serviceIsExternal",
        "serviceIsSpecial",
        "serviceClassificationSource",
    ]
    if all(col in df.columns for col in required):
        return df

    print("Network scope columns not found in CSV. Classifying endpoints on the fly...")
    config = load_network_scope_config()
    ip_cache = {}
    service_cache = {}

    def classify_cached(ip):
        key = str(ip)
        if key not in ip_cache:
            ip_cache[key] = classify_ip(ip, metadata={}, config=config)
        return ip_cache[key]

    def classify_service_cached(ip, port, proto):
        key = (str(ip), str(port), str(proto))
        if key not in service_cache:
            service_cache[key] = classify_service(
                ip,
                port=port,
                proto=proto,
                metadata={},
                config=config,
            )
        return service_cache[key]

    src_records = []
    dst_records = []
    service_records = []
    for row in df.itertuples(index=False):
        src_records.append(classify_cached(row.src_ip))
        dst_records.append(classify_cached(row.dst_ip))
        service_records.append(classify_service_cached(row.dst_ip, row.dst_port, row.proto))

    src_df = pd.DataFrame(src_records)
    dst_df = pd.DataFrame(dst_records)
    svc_df = pd.DataFrame(service_records)

    def optional_column(frame, name, default=""):
        if name in frame.columns:
            return frame[name].fillna(default).values
        return [default] * len(frame)

    df["srcScope"] = src_df["scope"].values
    df["dstScope"] = dst_df["scope"].values
    df["srcNetworkZone"] = src_df["networkZone"].values
    df["dstNetworkZone"] = dst_df["networkZone"].values
    df["srcContextRole"] = optional_column(src_df, "contextRole")
    df["dstContextRole"] = optional_column(dst_df, "contextRole")
    df["srcContextNetwork"] = optional_column(src_df, "contextNetwork")
    df["dstContextNetwork"] = optional_column(dst_df, "contextNetwork")
    df["srcContextSubnet"] = optional_column(src_df, "contextSubnet")
    df["dstContextSubnet"] = optional_column(dst_df, "contextSubnet")
    df["srcIsEnterpriseAsset"] = src_df["isEnterpriseAsset"].values
    df["dstIsEnterpriseAsset"] = dst_df["isEnterpriseAsset"].values
    df["srcIsExternalEndpoint"] = src_df["isExternalEndpoint"].values
    df["dstIsExternalEndpoint"] = dst_df["isExternalEndpoint"].values
    df["srcIsSpecialEndpoint"] = src_df["isSpecialEndpoint"].values
    df["dstIsSpecialEndpoint"] = dst_df["isSpecialEndpoint"].values
    df["srcClassificationSource"] = src_df["classificationSource"].values
    df["dstClassificationSource"] = dst_df["classificationSource"].values
    df["serviceScope"] = svc_df["serviceScope"].values
    df["serviceContextNetwork"] = optional_column(svc_df, "networkZone")
    df["serviceIsEnterprise"] = svc_df["isEnterpriseService"].values
    df["serviceIsExternal"] = svc_df["isExternalService"].values
    df["serviceIsSpecial"] = svc_df["isSpecialService"].values
    df["serviceClassificationSource"] = svc_df["classificationSource"].values
    return df


def prepare_time_windows(df):
    print("Preparing TimeWindow records...")

    grouped = df.groupby("windowId", dropna=False)

    windows = grouped.agg(
        start=("windowStart_dt", "min"),
        end=("windowEnd_dt", "max"),
        firstSeen=("timestamp_dt", "min"),
        lastSeen=("timestamp_dt", "max"),
        flowCount=("flow_id", "count"),
        totalBytes=("bytes", "sum"),
        totalPackets=("packets", "sum"),
        uniqueSrcIps=("src_ip", "nunique"),
        uniqueDstIps=("dst_ip", "nunique"),
        uniqueDstPorts=("dst_port", "nunique"),
        trainEligibleFlows=("train_eligible", "sum"),
    ).reset_index()

    source_counts = df.pivot_table(
        index="windowId",
        columns="flow_source",
        values="flow_id",
        aggfunc="count",
        fill_value=0,
    ).reset_index()

    for col in ["tcp_complete", "tcp_nocomplete", "udp_complete"]:
        if col not in source_counts.columns:
            source_counts[col] = 0

    windows = windows.merge(source_counts, on="windowId", how="left")

    windows = windows.rename(
        columns={
            "tcp_complete": "tcpCompleteFlows",
            "tcp_nocomplete": "tcpIncompleteFlows",
            "udp_complete": "udpFlows",
        }
    )

    for col in ["start", "end", "firstSeen", "lastSeen"]:
        windows[col] = windows[col].astype(str).str.replace(" ", "T", regex=False)

    int_cols = [
        "flowCount",
        "totalBytes",
        "totalPackets",
        "uniqueSrcIps",
        "uniqueDstIps",
        "uniqueDstPorts",
        "trainEligibleFlows",
        "tcpCompleteFlows",
        "tcpIncompleteFlows",
        "udpFlows",
    ]

    for col in int_cols:
        windows[col] = windows[col].fillna(0).astype(int)

    return windows


def prepare_observed_relationships(df):
    print("Preparing OBSERVED_IN_WINDOW relationships...")

    group_cols = [
        "windowId",
        "src_ip",
        "dst_ip",
        "dst_port",
        "proto",
        "serviceId",
        "srcScope",
        "dstScope",
        "srcNetworkZone",
        "dstNetworkZone",
        "srcContextRole",
        "dstContextRole",
        "srcContextNetwork",
        "dstContextNetwork",
        "srcContextSubnet",
        "dstContextSubnet",
        "srcIsEnterpriseAsset",
        "dstIsEnterpriseAsset",
        "srcIsExternalEndpoint",
        "dstIsExternalEndpoint",
        "srcIsSpecialEndpoint",
        "dstIsSpecialEndpoint",
        "srcClassificationSource",
        "dstClassificationSource",
        "serviceScope",
        "serviceContextNetwork",
        "serviceIsEnterprise",
        "serviceIsExternal",
        "serviceIsSpecial",
        "serviceClassificationSource",
    ]

    grouped = df.groupby(group_cols, dropna=False)

    rels = grouped.agg(
        flows=("flow_id", "count"),
        totalBytes=("bytes", "sum"),
        totalPackets=("packets", "sum"),
        firstSeen=("timestamp_dt", "min"),
        lastSeen=("timestamp_dt", "max"),
        trainEligibleFlows=("train_eligible", "sum"),
    ).reset_index()

    rels = rels.rename(
        columns={
            "src_ip": "srcIp",
            "dst_ip": "dstIp",
            "dst_port": "dstPort",
            "srcIsEnterpriseAsset": "srcIsEnterpriseAsset",
            "dstIsEnterpriseAsset": "dstIsEnterpriseAsset",
        }
    )

    for col in ["firstSeen", "lastSeen"]:
        rels[col] = rels[col].astype(str).str.replace(" ", "T", regex=False)

    int_cols = [
        "dstPort",
        "flows",
        "totalBytes",
        "totalPackets",
        "trainEligibleFlows",
    ]

    for col in int_cols:
        rels[col] = rels[col].fillna(0).astype(int)

    return rels


def prepare_global_consumes(df):
    print("Preparing global CONSUMES relationships...")

    group_cols = [
        "src_ip",
        "dst_ip",
        "dst_port",
        "proto",
        "serviceId",
        "srcScope",
        "dstScope",
        "srcNetworkZone",
        "dstNetworkZone",
        "srcContextRole",
        "dstContextRole",
        "srcContextNetwork",
        "dstContextNetwork",
        "srcContextSubnet",
        "dstContextSubnet",
        "srcIsEnterpriseAsset",
        "dstIsEnterpriseAsset",
        "srcIsExternalEndpoint",
        "dstIsExternalEndpoint",
        "srcIsSpecialEndpoint",
        "dstIsSpecialEndpoint",
        "srcClassificationSource",
        "dstClassificationSource",
        "serviceScope",
        "serviceContextNetwork",
        "serviceIsEnterprise",
        "serviceIsExternal",
        "serviceIsSpecial",
        "serviceClassificationSource",
    ]

    grouped = df.groupby(group_cols, dropna=False)

    rels = grouped.agg(
        flows=("flow_id", "count"),
        totalBytes=("bytes", "sum"),
        totalPackets=("packets", "sum"),
        firstSeen=("timestamp_dt", "min"),
        lastSeen=("timestamp_dt", "max"),
        trainEligibleFlows=("train_eligible", "sum"),
    ).reset_index()

    rels = rels.rename(
        columns={
            "src_ip": "srcIp",
            "dst_ip": "dstIp",
            "dst_port": "dstPort",
        }
    )

    for col in ["firstSeen", "lastSeen"]:
        rels[col] = rels[col].astype(str).str.replace(" ", "T", regex=False)

    int_cols = [
        "dstPort",
        "flows",
        "totalBytes",
        "totalPackets",
        "trainEligibleFlows",
    ]

    for col in int_cols:
        rels[col] = rels[col].fillna(0).astype(int)

    return rels


def import_time_windows(session, windows):
    query = """
    UNWIND $rows AS row
    MERGE (w:TimeWindow {windowId: row.windowId})
    SET
      w.start = row.start,
      w.end = row.end,
      w.firstSeen = row.firstSeen,
      w.lastSeen = row.lastSeen,
      w.flowCount = row.flowCount,
      w.totalBytes = row.totalBytes,
      w.totalPackets = row.totalPackets,
      w.uniqueSrcIps = row.uniqueSrcIps,
      w.uniqueDstIps = row.uniqueDstIps,
      w.uniqueDstPorts = row.uniqueDstPorts,
      w.trainEligibleFlows = row.trainEligibleFlows,
      w.tcpCompleteFlows = row.tcpCompleteFlows,
      w.tcpIncompleteFlows = row.tcpIncompleteFlows,
      w.udpFlows = row.udpFlows,
      w.importSource = "tstat_etiquetado.csv"
    """

    run_batches(session, query, to_records(windows), 1000, "TimeWindow")


def import_observed_relationships(session, rels):
    query = """
    UNWIND $rows AS row

    MERGE (src:Device {ip: row.srcIp})
    SET
      src.scope = row.srcScope,
      src.networkZone = row.srcNetworkZone,
      src.contextRole = row.srcContextRole,
      src.contextNetwork = row.srcContextNetwork,
      src.contextSubnet = row.srcContextSubnet,
      src.isEnterpriseAsset = row.srcIsEnterpriseAsset,
      src.isExternalEndpoint = row.srcIsExternalEndpoint,
      src.isSpecialEndpoint = row.srcIsSpecialEndpoint,
      src.classificationSource = row.srcClassificationSource
    FOREACH (_ IN CASE WHEN row.srcIsEnterpriseAsset THEN [1] ELSE [] END | SET src:EnterpriseAsset)
    FOREACH (_ IN CASE WHEN row.srcIsExternalEndpoint THEN [1] ELSE [] END | SET src:ExternalEndpoint)
    FOREACH (_ IN CASE WHEN row.srcIsSpecialEndpoint THEN [1] ELSE [] END | SET src:SpecialEndpoint)

    MERGE (dst:Device {ip: row.dstIp})
    SET
      dst.scope = row.dstScope,
      dst.networkZone = row.dstNetworkZone,
      dst.contextRole = row.dstContextRole,
      dst.contextNetwork = row.dstContextNetwork,
      dst.contextSubnet = row.dstContextSubnet,
      dst.isEnterpriseAsset = row.dstIsEnterpriseAsset,
      dst.isExternalEndpoint = row.dstIsExternalEndpoint,
      dst.isSpecialEndpoint = row.dstIsSpecialEndpoint,
      dst.classificationSource = row.dstClassificationSource
    FOREACH (_ IN CASE WHEN row.dstIsEnterpriseAsset THEN [1] ELSE [] END | SET dst:EnterpriseAsset)
    FOREACH (_ IN CASE WHEN row.dstIsExternalEndpoint THEN [1] ELSE [] END | SET dst:ExternalEndpoint)
    FOREACH (_ IN CASE WHEN row.dstIsSpecialEndpoint THEN [1] ELSE [] END | SET dst:SpecialEndpoint)

    MERGE (svc:Service {id: row.serviceId})
    SET
      svc.ip = row.dstIp,
      svc.port = row.dstPort,
      svc.proto = row.proto,
      svc.scope = row.serviceScope,
      svc.serviceScope = row.serviceScope,
      svc.networkZone = row.dstNetworkZone,
      svc.contextNetwork = row.serviceContextNetwork,
      svc.contextSubnet = row.dstContextSubnet,
      svc.isEnterpriseService = row.serviceIsEnterprise,
      svc.isExternalService = row.serviceIsExternal,
      svc.isSpecialService = row.serviceIsSpecial,
      svc.classificationSource = row.serviceClassificationSource
    FOREACH (_ IN CASE WHEN row.serviceIsEnterprise THEN [1] ELSE [] END | SET svc:EnterpriseService)
    FOREACH (_ IN CASE WHEN row.serviceIsExternal THEN [1] ELSE [] END | SET svc:ExternalServiceEndpoint)
    FOREACH (_ IN CASE WHEN row.serviceIsSpecial THEN [1] ELSE [] END | SET svc:SpecialServiceEndpoint)

    MERGE (dst)-[:OFFERS]->(svc)

    MERGE (src)-[r:OBSERVED_IN_WINDOW {windowId: row.windowId}]->(svc)
    SET
      r.serviceId = row.serviceId,
      r.flows = row.flows,
      r.totalBytes = row.totalBytes,
      r.totalPackets = row.totalPackets,
      r.firstSeen = row.firstSeen,
      r.lastSeen = row.lastSeen,
      r.trainEligibleFlows = row.trainEligibleFlows
    """

    run_batches(session, query, to_records(rels), 1000, "OBSERVED_IN_WINDOW")


def import_global_consumes(session, rels):
    query = """
    UNWIND $rows AS row

    MERGE (src:Device {ip: row.srcIp})

    MERGE (svc:Service {id: row.serviceId})
    SET
      svc.ip = row.dstIp,
      svc.port = row.dstPort,
      svc.proto = row.proto,
      svc.scope = row.serviceScope,
      svc.serviceScope = row.serviceScope,
      svc.networkZone = row.dstNetworkZone,
      svc.contextNetwork = row.serviceContextNetwork,
      svc.contextSubnet = row.dstContextSubnet,
      svc.isEnterpriseService = row.serviceIsEnterprise,
      svc.isExternalService = row.serviceIsExternal,
      svc.isSpecialService = row.serviceIsSpecial,
      svc.classificationSource = row.serviceClassificationSource
    FOREACH (_ IN CASE WHEN row.serviceIsEnterprise THEN [1] ELSE [] END | SET svc:EnterpriseService)
    FOREACH (_ IN CASE WHEN row.serviceIsExternal THEN [1] ELSE [] END | SET svc:ExternalServiceEndpoint)
    FOREACH (_ IN CASE WHEN row.serviceIsSpecial THEN [1] ELSE [] END | SET svc:SpecialServiceEndpoint)

    MERGE (src)-[r:CONSUMES]->(svc)
    SET
      r.firstSeen = row.firstSeen,
      r.lastSeen = row.lastSeen,
      r.flows = row.flows,
      r.totalBytes = row.totalBytes,
      r.totalPackets = row.totalPackets,
      r.trainEligibleFlows = row.trainEligibleFlows
    """

    run_batches(session, query, to_records(rels), 1000, "CONSUMES")


def get_counts(session):
    query = """
    RETURN
      count { MATCH (:Device) } AS devices,
      count { MATCH (:Device:EnterpriseAsset) } AS enterpriseAssets,
      count { MATCH (:Device:ExternalEndpoint) } AS externalEndpoints,
      count { MATCH (:Device:SpecialEndpoint) } AS specialEndpoints,
      count { MATCH (:Service) } AS services,
      count { MATCH (:Service:EnterpriseService) } AS enterpriseServices,
      count { MATCH (:Service:ExternalServiceEndpoint) } AS externalServices,
      count { MATCH (:Service:SpecialServiceEndpoint) } AS specialServices,
      count { MATCH (:TimeWindow) } AS windows,
      count { MATCH ()-[:CONSUMES]->() } AS consumes,
      count { MATCH ()-[:OFFERS]->() } AS offers,
      count { MATCH ()-[:OBSERVED_IN_WINDOW]->() } AS observedInWindow
    """

    record = session.run(query).single()
    return record.data() if record else {}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reset", action="store_true", help="Delete all Neo4j data before import")
    args = parser.parse_args()

    start = time.time()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    df = prepare_dataframe()

    windows = prepare_time_windows(df)
    observed_rels = prepare_observed_relationships(df)
    global_rels = prepare_global_consumes(df)

    print(f"Prepared windows: {len(windows)}")
    print(f"Prepared observed relationships: {len(observed_rels)}")
    print(f"Prepared global CONSUMES relationships: {len(global_rels)}")

    if not NEO4J_PASSWORD:
        raise RuntimeError("NEO4J_PASSWORD is required; no password is hardcoded by this script.")

    driver = GraphDatabase.driver(
        NEO4J_URI,
        auth=(NEO4J_USER, NEO4J_PASSWORD),
    )

    try:
        driver.verify_connectivity()

        with driver.session() as session:
            if args.reset:
                reset_database(session)

            print("Creating constraints and indexes...")
            create_constraints(session)

            print("Importing TimeWindow nodes...")
            import_time_windows(session, windows)

            print("Importing observed relationships...")
            import_observed_relationships(session, observed_rels)

            print("Importing global CONSUMES relationships...")
            import_global_consumes(session, global_rels)

            print("Collecting counts...")
            counts = get_counts(session)

    finally:
        driver.close()

    elapsed = round(time.time() - start, 2)

    summary = {
        "status": "ok",
        "reset": args.reset,
        "input_csv": str(CSV_PATH),
        "source_rows": int(len(df)),
        "time_windows_prepared": int(len(windows)),
        "observed_relationships_prepared": int(len(observed_rels)),
        "global_consumes_prepared": int(len(global_rels)),
        "neo4j_counts": counts,
        "elapsed_seconds": elapsed,
    }

    with open(OUTPUT_SUMMARY, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print()
    print("Neo4j import finished successfully.")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
