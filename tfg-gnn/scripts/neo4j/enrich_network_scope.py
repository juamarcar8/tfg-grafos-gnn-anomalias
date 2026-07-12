from __future__ import annotations

from argparse import ArgumentParser
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import sys
import time

from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common.network_scope import (
    classify_asset_role,
    classify_service_kind,
    load_network_scope_config,
    normalize_scope,
)


OUTPUT_DIR = ROOT / "data" / "analysis" / "network_scope"
SUMMARY_JSON = OUTPUT_DIR / "network_scope_summary.json"

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")
VALIDATION = "NETWORK SCOPE OK"


def neo4j_auth():
    password = os.getenv("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("Falta NEO4J_PASSWORD para conectar con Neo4j.")
    return (os.getenv("NEO4J_USER", NEO4J_USER), password)


def write_json(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def run_query(session, query: str, **params) -> list[dict]:
    return [row.data() for row in session.run(query, **params)]


def scan_hint_count(phases, labels, config: dict) -> int:
    return 0


def update_devices(session, config, update_labels: bool):
    rows = run_query(
        session,
        """
        MATCH (d:Device)
        RETURN d.ip AS ip
        ORDER BY ip
        """,
    )
    updates = []
    for row in rows:
        classified = classify_asset_role(
            row.get("ip"),
            metadata={},
            config=config,
        )
        updates.append(
            {
                "ip": row.get("ip"),
                "scope": classified["scope"],
                "assetScope": classified["assetScope"],
                "networkZone": classified["networkZone"],
                "contextRole": classified.get("contextRole", ""),
                "contextNetwork": classified.get("contextNetwork", ""),
                "contextSubnet": classified.get("contextSubnet", ""),
                "isEnterpriseAsset": classified["isEnterpriseAsset"],
                "isProtectedEnterpriseAsset": classified["isProtectedEnterpriseAsset"],
                "isKnownScenarioAsset": classified["isKnownScenarioAsset"],
                "isExternalEndpoint": classified["isExternalEndpoint"],
                "isExternalObservedEndpoint": classified["isExternalObservedEndpoint"],
                "isSpecialEndpoint": classified["isSpecialEndpoint"],
                "classificationSource": classified["classificationSource"],
            }
        )

    query = """
    UNWIND $rows AS row
    MATCH (d:Device {ip: row.ip})
    SET
      d.scope = row.scope,
      d.assetScope = row.assetScope,
      d.networkZone = row.networkZone,
      d.contextRole = row.contextRole,
      d.contextNetwork = row.contextNetwork,
      d.contextSubnet = row.contextSubnet,
      d.isEnterpriseAsset = row.isEnterpriseAsset,
      d.isProtectedEnterpriseAsset = row.isProtectedEnterpriseAsset,
      d.isKnownScenarioAsset = row.isKnownScenarioAsset,
      d.isExternalEndpoint = row.isExternalEndpoint,
      d.isExternalObservedEndpoint = row.isExternalObservedEndpoint,
      d.isSpecialEndpoint = row.isSpecialEndpoint,
      d.classificationSource = row.classificationSource,
      d.networkScopeUpdatedAt = $updatedAt
    """
    if update_labels:
        query += """
        REMOVE d:EnterpriseAsset:ProtectedEnterpriseAsset:KnownScenarioAsset:ExternalEndpoint:ExternalObservedEndpoint:SpecialEndpoint
        FOREACH (_ IN CASE WHEN row.isEnterpriseAsset THEN [1] ELSE [] END | SET d:EnterpriseAsset)
        FOREACH (_ IN CASE WHEN row.isProtectedEnterpriseAsset THEN [1] ELSE [] END | SET d:ProtectedEnterpriseAsset)
        FOREACH (_ IN CASE WHEN row.isKnownScenarioAsset THEN [1] ELSE [] END | SET d:KnownScenarioAsset)
        FOREACH (_ IN CASE WHEN row.isExternalObservedEndpoint THEN [1] ELSE [] END | SET d:ExternalEndpoint:ExternalObservedEndpoint)
        FOREACH (_ IN CASE WHEN row.isSpecialEndpoint THEN [1] ELSE [] END | SET d:SpecialEndpoint)
        """
    session.run(query, rows=updates, updatedAt=datetime.now(timezone.utc).isoformat()).consume()
    return len(updates)


def collect_service_rows(session):
    rows = run_query(
        session,
        """
        MATCH (s:Service)
        OPTIONAL MATCH (d:Device {ip: s.ip})
        OPTIONAL MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(s)
        WITH
          s,
          d,
          count(DISTINCT r.windowId) AS observedWindows,
          sum(coalesce(r.flows, 0)) AS observedFlows,
          count(DISTINCT src.ip) AS uniqueSources,
          [] AS phases,
          [] AS labels
        RETURN
          s.id AS id,
          coalesce(s.ip, '') AS ip,
          coalesce(s.port, 0) AS port,
          coalesce(s.proto, '') AS proto,
          coalesce(d.contextRole, '') AS role,
          coalesce(d.contextNetwork, d.networkZone, '') AS network,
          observedWindows,
          observedFlows,
          uniqueSources,
          phases,
          labels
        ORDER BY id
        """,
    )
    fanout_rows = run_query(
        session,
        """
        MATCH (s:Service)
        WHERE coalesce(s.ip, '') <> ''
        RETURN coalesce(s.ip, '') AS ip, count(DISTINCT s.port) AS maxPortFanoutToSameTarget
        """,
    )
    fanout_by_ip = {row["ip"]: row["maxPortFanoutToSameTarget"] for row in fanout_rows}
    for row in rows:
        row["maxPortFanoutToSameTarget"] = fanout_by_ip.get(row.get("ip"), 0)
    return rows


def update_services(session, config, update_labels: bool):
    rows = collect_service_rows(session)
    updates = []
    for row in rows:
        observations = {
            "observedWindows": row.get("observedWindows"),
            "observedFlows": row.get("observedFlows"),
            "uniqueSources": row.get("uniqueSources"),
            "maxPortFanoutToSameTarget": row.get("maxPortFanoutToSameTarget"),
            "scanPhaseHintCount": scan_hint_count(row.get("phases"), row.get("labels"), config),
            "phases": row.get("phases") or [],
            "labels": row.get("labels") or [],
        }
        classified = classify_service_kind(
            {
                "id": row.get("id"),
                "ip": row.get("ip"),
                "port": row.get("port"),
                "proto": row.get("proto"),
                "role": row.get("role"),
                "network": row.get("network"),
            },
            observations=observations,
            config=config,
        )
        updates.append(
            {
                "id": row.get("id"),
                "scope": classified["scope"],
                "serviceScope": classified["serviceScope"],
                "serviceKind": classified["serviceKind"],
                "networkZone": classified["networkZone"],
                "isEnterpriseService": classified["isEnterpriseService"],
                "isEnterpriseServiceEndpointObserved": classified["isEnterpriseServiceEndpointObserved"],
                "isCandidateEnterpriseService": classified["isCandidateEnterpriseService"],
                "isScannedPortEndpoint": classified["isScannedPortEndpoint"],
                "isExternalService": classified["isExternalService"],
                "isExternalServiceEndpoint": classified["isExternalServiceEndpoint"],
                "isSpecialService": classified["isSpecialService"],
                "isSpecialServiceEndpoint": classified["isSpecialServiceEndpoint"],
                "classificationSource": classified["classificationSource"],
                "serviceClassificationSource": classified["serviceClassificationSource"],
                "observedWindows": classified["observedWindows"],
                "observedFlows": classified["observedFlows"],
                "uniqueSources": classified["uniqueSources"],
                "maxPortFanoutToSameTarget": classified["maxPortFanoutToSameTarget"],
                "scanPhaseHintCount": classified["scanPhaseHintCount"],
            }
        )

    query = """
    UNWIND $rows AS row
    MATCH (s:Service {id: row.id})
    SET
      s.scope = row.scope,
      s.serviceScope = row.serviceScope,
      s.serviceKind = row.serviceKind,
      s.networkZone = row.networkZone,
      s.isEnterpriseService = row.isEnterpriseService,
      s.isEnterpriseServiceEndpointObserved = row.isEnterpriseServiceEndpointObserved,
      s.isCandidateEnterpriseService = row.isCandidateEnterpriseService,
      s.isScannedPortEndpoint = row.isScannedPortEndpoint,
      s.isExternalService = row.isExternalService,
      s.isExternalServiceEndpoint = row.isExternalServiceEndpoint,
      s.isSpecialService = row.isSpecialService,
      s.isSpecialServiceEndpoint = row.isSpecialServiceEndpoint,
      s.classificationSource = row.classificationSource,
      s.serviceClassificationSource = row.serviceClassificationSource,
      s.observedWindows = row.observedWindows,
      s.observedFlows = row.observedFlows,
      s.uniqueSources = row.uniqueSources,
      s.maxPortFanoutToSameTarget = row.maxPortFanoutToSameTarget,
      s.scanPhaseHintCount = row.scanPhaseHintCount,
      s.networkScopeUpdatedAt = $updatedAt
    """
    if update_labels:
        query += """
        REMOVE s:EnterpriseService:EnterpriseServiceEndpointObserved:CandidateEnterpriseService:ScannedPortEndpoint:ExternalServiceEndpoint:SpecialServiceEndpoint
        FOREACH (_ IN CASE WHEN row.isEnterpriseServiceEndpointObserved THEN [1] ELSE [] END | SET s:EnterpriseServiceEndpointObserved)
        FOREACH (_ IN CASE WHEN row.isEnterpriseService THEN [1] ELSE [] END | SET s:EnterpriseService)
        FOREACH (_ IN CASE WHEN row.isCandidateEnterpriseService THEN [1] ELSE [] END | SET s:CandidateEnterpriseService)
        FOREACH (_ IN CASE WHEN row.isScannedPortEndpoint THEN [1] ELSE [] END | SET s:ScannedPortEndpoint)
        FOREACH (_ IN CASE WHEN row.isExternalServiceEndpoint THEN [1] ELSE [] END | SET s:ExternalServiceEndpoint)
        FOREACH (_ IN CASE WHEN row.isSpecialServiceEndpoint THEN [1] ELSE [] END | SET s:SpecialServiceEndpoint)
        """
    session.run(query, rows=updates, updatedAt=datetime.now(timezone.utc).isoformat()).consume()
    return len(updates)


def collect_summary(session, started_at: float, config: dict):
    data = session.run(
        """
        RETURN
          count { MATCH (:Device) } AS totalDevices,
          count { MATCH (:Device) } AS observedIps,
          count { MATCH (:Device:EnterpriseAsset) } AS enterpriseAssets,
          count { MATCH (:Device:ProtectedEnterpriseAsset) } AS protectedEnterpriseAssets,
          count { MATCH (:Device:KnownScenarioAsset) } AS knownScenarioAssets,
          count { MATCH (:Device:ExternalEndpoint) } AS externalEndpoints,
          count { MATCH (:Device:ExternalObservedEndpoint) } AS externalObservedEndpoints,
          count { MATCH (:Device:SpecialEndpoint) } AS specialEndpoints,
          count { MATCH (d:Device) WHERE d.assetScope = 'unknown_observed_endpoint' } AS unknownObservedEndpoints,
          count { MATCH (d:Device) WHERE d.scope = 'private_observed' } AS privateObserved,
          count { MATCH (d:Device) WHERE d.scope = 'unknown_observed' } AS unknownObserved,
          count { MATCH (:Service) } AS totalServices,
          count { MATCH (:Service) } AS observedServiceEndpoints,
          count { MATCH (:Service:EnterpriseService) } AS enterpriseServices,
          count { MATCH (:Service:EnterpriseServiceEndpointObserved) } AS enterpriseServiceEndpointsObserved,
          count { MATCH (:Service:CandidateEnterpriseService) } AS candidateEnterpriseServices,
          count { MATCH (:Service:ScannedPortEndpoint) } AS scannedPortEndpoints,
          count { MATCH (:Service:ExternalServiceEndpoint) } AS externalServiceEndpoints,
          count { MATCH (:Service:ExternalServiceEndpoint) } AS externalServices,
          count { MATCH (:Service:SpecialServiceEndpoint) } AS specialServiceEndpoints,
          count { MATCH (:Service:SpecialServiceEndpoint) } AS specialServices,
          count { MATCH (s:Service) WHERE s.serviceScope = 'unknown_service_endpoint' } AS unknownServiceEndpoints,
          count { MATCH (s:Service) WHERE s.serviceScope = 'unknown_service_endpoint' } AS unknownServices,
          count {
            MATCH (d:Device)
            WHERE (d:EnterpriseAsset AND d:ExternalEndpoint)
               OR (d:EnterpriseAsset AND d:SpecialEndpoint)
               OR (d:ExternalEndpoint AND d:SpecialEndpoint)
               OR (d:ProtectedEnterpriseAsset AND d:ExternalObservedEndpoint)
               OR (d:ProtectedEnterpriseAsset AND d:SpecialEndpoint)
               OR (d:ExternalObservedEndpoint AND d:SpecialEndpoint)
          } AS contradictoryDevices,
          count {
            MATCH (s:Service)
            WHERE (s:EnterpriseService AND s:ExternalServiceEndpoint)
               OR (s:EnterpriseService AND s:SpecialServiceEndpoint)
               OR (s:ExternalServiceEndpoint AND s:SpecialServiceEndpoint)
               OR (s:CandidateEnterpriseService AND s:ScannedPortEndpoint)
               OR (s:SpecialServiceEndpoint AND s:CandidateEnterpriseService)
          } AS contradictoryServices
        """
    ).single().data()
    contradictions = int(data.get("contradictoryDevices") or 0) + int(data.get("contradictoryServices") or 0)
    data.update(
        {
            "status": "ok" if contradictions == 0 else "warning",
            "message": (
                "Enriquecimiento de scope de red completado correctamente."
                if contradictions == 0
                else "Enriquecimiento completado con labels contradictorios; revisar summary."
            ),
            "generatedAt": datetime.now(timezone.utc).isoformat(),
            "configPath": config.get("_config_path"),
            "outputSummary": str(SUMMARY_JSON),
            "elapsedSeconds": round(time.time() - started_at, 3),
            "validation": VALIDATION if contradictions == 0 else "NETWORK SCOPE WARNING",
        }
    )
    return data


def enrich_network_scope(config_path=None, update_device_labels=True, update_service_labels=True):
    start = time.time()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    config = load_network_scope_config(config_path)
    with GraphDatabase.driver(NEO4J_URI, auth=neo4j_auth()) as driver:
        driver.verify_connectivity()
        with driver.session(database="neo4j") as session:
            update_devices(session, config, update_device_labels)
            update_services(session, config, update_service_labels)
            summary = collect_summary(session, start, config)
    write_json(SUMMARY_JSON, summary)
    return summary


def parse_args():
    parser = ArgumentParser(description="Enriquece Device y Service con scope de red.")
    parser.add_argument("--config-path", default=None)
    parser.add_argument("--no-device-labels", action="store_true")
    parser.add_argument("--no-service-labels", action="store_true")
    return parser.parse_args()


def main():
    args = parse_args()
    summary = enrich_network_scope(
        config_path=args.config_path,
        update_device_labels=not args.no_device_labels,
        update_service_labels=not args.no_service_labels,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
