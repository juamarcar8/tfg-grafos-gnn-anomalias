from __future__ import annotations

from argparse import ArgumentParser
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import time

from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = ROOT / "data" / "analysis" / "network_topology"
SUMMARY_JSON = OUTPUT_DIR / "network_topology_summary.json"

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")
VALIDATION = "NETWORK TOPOLOGY OK"


def neo4j_auth():
    password = os.getenv("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("Falta NEO4J_PASSWORD para conectar con Neo4j.")
    return (os.getenv("NEO4J_USER", NEO4J_USER), password)


def write_json(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def create_constraints(session):
    for query in [
        """
        CREATE CONSTRAINT networkzone_name IF NOT EXISTS
        FOR (z:NetworkZone)
        REQUIRE z.name IS UNIQUE
        """,
        """
        CREATE CONSTRAINT topologysummary_id IF NOT EXISTS
        FOR (t:TopologySummary)
        REQUIRE t.id IS UNIQUE
        """,
    ]:
        session.run(query).consume()


def rebuild_zones(session, generated_at: str, include_external_summary: bool):
    zone_filter = "" if include_external_summary else "WHERE coalesce(d.isProtectedEnterpriseAsset, false) OR coalesce(d.isKnownScenarioAsset, false)"
    session.run(
        f"""
        MATCH (d:Device)
        {zone_filter}
        WITH coalesce(d.networkZone, d.assetScope, d.scope, 'unknown_observed') AS zoneName,
             count(d) AS observedIps,
             sum(CASE WHEN coalesce(d.isProtectedEnterpriseAsset, false) THEN 1 ELSE 0 END) AS protectedEnterpriseAssets,
             sum(CASE WHEN coalesce(d.isKnownScenarioAsset, false) THEN 1 ELSE 0 END) AS knownScenarioAssets,
             sum(CASE WHEN coalesce(d.isExternalObservedEndpoint, false) THEN 1 ELSE 0 END) AS externalObservedEndpoints,
             sum(CASE WHEN coalesce(d.isSpecialEndpoint, false) THEN 1 ELSE 0 END) AS specialEndpoints,
             sum(CASE WHEN coalesce(d.assetScope, '') = 'unknown_observed_endpoint' THEN 1 ELSE 0 END) AS unknownObservedEndpoints
        MERGE (z:NetworkZone {{name: zoneName}})
        ON CREATE SET z.createdAt = $generatedAt
        SET
          z.updatedAt = $generatedAt,
          z.observedIps = observedIps,
          z.deviceCount = observedIps,
          z.protectedEnterpriseAssets = protectedEnterpriseAssets,
          z.knownScenarioAssets = knownScenarioAssets,
          z.externalObservedEndpoints = externalObservedEndpoints,
          z.specialEndpoints = specialEndpoints,
          z.unknownObservedEndpoints = unknownObservedEndpoints
        """,
        generatedAt=generated_at,
    ).consume()

    session.run(
        """
        MATCH (s:Service)
        WITH coalesce(s.networkZone, s.serviceScope, 'unknown_service_endpoint') AS zoneName,
             count(s) AS observedServiceEndpoints,
             sum(CASE WHEN coalesce(s.isEnterpriseServiceEndpointObserved, false) THEN 1 ELSE 0 END) AS enterpriseServiceEndpointsObserved,
             sum(CASE WHEN coalesce(s.isCandidateEnterpriseService, false) THEN 1 ELSE 0 END) AS candidateEnterpriseServices,
             sum(CASE WHEN coalesce(s.isScannedPortEndpoint, false) THEN 1 ELSE 0 END) AS scannedPortEndpoints,
             sum(CASE WHEN coalesce(s.isExternalServiceEndpoint, false) THEN 1 ELSE 0 END) AS externalServiceEndpoints,
             sum(CASE WHEN coalesce(s.isSpecialServiceEndpoint, false) THEN 1 ELSE 0 END) AS specialServiceEndpoints,
             sum(CASE WHEN coalesce(s.serviceScope, '') = 'unknown_service_endpoint' THEN 1 ELSE 0 END) AS unknownServiceEndpoints
        MERGE (z:NetworkZone {name: zoneName})
        ON CREATE SET z.createdAt = $generatedAt
        SET
          z.updatedAt = $generatedAt,
          z.observedServiceEndpoints = observedServiceEndpoints,
          z.serviceCount = observedServiceEndpoints,
          z.enterpriseServiceEndpointsObserved = enterpriseServiceEndpointsObserved,
          z.candidateEnterpriseServices = candidateEnterpriseServices,
          z.scannedPortEndpoints = scannedPortEndpoints,
          z.externalServiceEndpoints = externalServiceEndpoints,
          z.specialServiceEndpoints = specialServiceEndpoints,
          z.unknownServiceEndpoints = unknownServiceEndpoints
        """,
        generatedAt=generated_at,
    ).consume()


def link_entities_to_zones(session, generated_at: str):
    session.run(
        """
        MATCH ()-[r:BELONGS_TO_ZONE|EXPOSED_IN_ZONE|OBSERVED_AS_SCANNED_PORT_IN_ZONE]->(:NetworkZone)
        DELETE r
        """
    ).consume()
    session.run(
        """
        MATCH (d:Device)
        WHERE coalesce(d.isProtectedEnterpriseAsset, false) = true
           OR coalesce(d.isKnownScenarioAsset, false) = true
        MATCH (z:NetworkZone {name: coalesce(d.networkZone, d.assetScope, d.scope, 'unknown_observed')})
        MERGE (d)-[r:BELONGS_TO_ZONE]->(z)
        SET r.updatedAt = $generatedAt,
            r.assetScope = d.assetScope
        """,
        generatedAt=generated_at,
    ).consume()
    session.run(
        """
        MATCH (s:Service)
        WHERE coalesce(s.isCandidateEnterpriseService, false) = true
        MATCH (z:NetworkZone {name: coalesce(s.networkZone, s.serviceScope, 'unknown_service_endpoint')})
        MERGE (s)-[r:EXPOSED_IN_ZONE]->(z)
        SET r.updatedAt = $generatedAt,
            r.serviceKind = s.serviceKind
        """,
        generatedAt=generated_at,
    ).consume()
    session.run(
        """
        MATCH (s:Service)
        WHERE coalesce(s.isScannedPortEndpoint, false) = true
        MATCH (z:NetworkZone {name: coalesce(s.networkZone, s.serviceScope, 'unknown_service_endpoint')})
        MERGE (s)-[r:OBSERVED_AS_SCANNED_PORT_IN_ZONE]->(z)
        SET r.updatedAt = $generatedAt,
            r.serviceKind = s.serviceKind
        """,
        generatedAt=generated_at,
    ).consume()


def rebuild_zone_communications(session, generated_at: str, rebuild: bool):
    if rebuild:
        session.run("MATCH (:NetworkZone)-[r:COMMUNICATES_WITH]->(:NetworkZone) DELETE r").consume()
    rows = [
        row.data()
        for row in session.run(
            """
            MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
            WITH
              coalesce(src.networkZone, src.assetScope, src.scope, 'unknown_observed') AS srcZone,
              coalesce(svc.networkZone, svc.serviceScope, 'unknown_service_endpoint') AS dstZone,
              r,
              svc
            RETURN
              srcZone,
              dstZone,
              count(r) AS observedRelationships,
              sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelationships,
              sum(CASE WHEN coalesce(svc.isExternalServiceEndpoint, false) = true THEN 1 ELSE 0 END) AS externalContacts,
              sum(CASE WHEN coalesce(svc.isScannedPortEndpoint, false) = true THEN 1 ELSE 0 END) AS scannedPortContacts,
              collect(DISTINCT coalesce(svc.port, r.dstPort, 0))[0..10] AS topPorts,
              collect(DISTINCT coalesce(svc.proto, r.proto, ''))[0..10] AS topProtocols,
              max(r.gnnAnomalyScore) AS maxAnomalyScore
            ORDER BY observedRelationships DESC, srcZone ASC, dstZone ASC
            """
        )
    ]
    session.run(
        """
        UNWIND $rows AS row
        MERGE (a:NetworkZone {name: row.srcZone})
        ON CREATE SET a.createdAt = $generatedAt
        MERGE (b:NetworkZone {name: row.dstZone})
        ON CREATE SET b.createdAt = $generatedAt
        MERGE (a)-[r:COMMUNICATES_WITH]->(b)
        SET
          r.updatedAt = $generatedAt,
          r.observedRelationships = row.observedRelationships,
          r.anomalyRelationships = row.anomalyRelationships,
          r.externalContacts = row.externalContacts,
          r.scannedPortContacts = row.scannedPortContacts,
          r.topPorts = row.topPorts,
          r.topProtocols = row.topProtocols,
          r.maxAnomalyScore = row.maxAnomalyScore
        """,
        rows=rows,
        generatedAt=generated_at,
    ).consume()
    return len(rows)


def update_zone_metrics(session):
    session.run(
        """
        MATCH (z:NetworkZone)
        OPTIONAL MATCH (d:Device)-[:BELONGS_TO_ZONE]->(z)
        WITH z, count(DISTINCT d) AS scopedDevices
        OPTIONAL MATCH (s:Service)-[:EXPOSED_IN_ZONE]->(z)
        WITH z, scopedDevices, count(DISTINCT s) AS candidateServices
        OPTIONAL MATCH (scanned:Service)-[:OBSERVED_AS_SCANNED_PORT_IN_ZONE]->(z)
        WITH z, scopedDevices, candidateServices, count(DISTINCT scanned) AS scannedPorts
        OPTIONAL MATCH (z)-[out:COMMUNICATES_WITH]->()
        WITH z, scopedDevices, candidateServices, scannedPorts,
             sum(coalesce(out.observedRelationships, 0)) AS observedOut,
             sum(coalesce(out.anomalyRelationships, 0)) AS anomaliesOut,
             sum(coalesce(out.externalContacts, 0)) AS externalContacts
        SET
          z.enterpriseDeviceCount = scopedDevices,
          z.enterpriseServiceCount = candidateServices,
          z.candidateEnterpriseServices = candidateServices,
          z.scannedPortEndpointsLinked = scannedPorts,
          z.observedRelationships = coalesce(observedOut, 0),
          z.anomalyRelationships = coalesce(anomaliesOut, 0),
          z.externalContacts = coalesce(externalContacts, 0)
        """
    ).consume()


def collect_summary(session, generated_at: str, elapsed: float, zone_communications: int):
    summary = session.run(
        """
        RETURN
          count { MATCH (:Device) } AS observedIps,
          count { MATCH (:Device:EnterpriseAsset) } AS enterpriseAssets,
          count { MATCH (:Device:ProtectedEnterpriseAsset) } AS protectedEnterpriseAssets,
          count { MATCH (:Device:KnownScenarioAsset) } AS knownScenarioAssets,
          count { MATCH (:Device:ExternalEndpoint) } AS externalEndpoints,
          count { MATCH (:Device:ExternalObservedEndpoint) } AS externalObservedEndpoints,
          count { MATCH (:Device:SpecialEndpoint) } AS specialEndpoints,
          count { MATCH (d:Device) WHERE d.assetScope = 'unknown_observed_endpoint' } AS unknownObservedEndpoints,
          count { MATCH (:Service) } AS observedServiceEndpoints,
          count { MATCH (:Service:EnterpriseService) } AS enterpriseServices,
          count { MATCH (:Service:EnterpriseServiceEndpointObserved) } AS enterpriseServiceEndpointsObserved,
          count { MATCH (:Service:CandidateEnterpriseService) } AS candidateEnterpriseServices,
          count { MATCH (:Service:ScannedPortEndpoint) } AS scannedPortEndpoints,
          count { MATCH (:Service:ExternalServiceEndpoint) } AS externalServiceEndpoints,
          count { MATCH (:Service:ExternalServiceEndpoint) } AS externalServices,
          count { MATCH (:Service:SpecialServiceEndpoint) } AS specialServiceEndpoints,
          count { MATCH (s:Service) WHERE s.serviceScope = 'unknown_service_endpoint' } AS unknownServiceEndpoints,
          count { MATCH (:NetworkZone) } AS networkZones
        """
    ).single().data()
    summary["zoneCommunications"] = zone_communications
    session.run(
        """
        MERGE (t:TopologySummary {id: 'network_topology_current'})
        ON CREATE SET t.createdAt = $generatedAt
        SET t += $summary,
            t.updatedAt = $generatedAt,
            t.validation = $validation
        """,
        generatedAt=generated_at,
        summary=summary,
        validation=VALIDATION,
    ).consume()
    summary.update(
        {
            "status": "ok",
            "message": "Topologia empresarial agregada construida correctamente.",
            "generatedAt": generated_at,
            "outputSummary": str(SUMMARY_JSON),
            "elapsedSeconds": round(elapsed, 3),
            "validation": VALIDATION,
        }
    )
    return summary


def build_network_topology(include_external_summary=True, rebuild_zone_relationships=True):
    start = time.time()
    generated_at = datetime.now(timezone.utc).isoformat()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    with GraphDatabase.driver(NEO4J_URI, auth=neo4j_auth()) as driver:
        driver.verify_connectivity()
        with driver.session(database="neo4j") as session:
            create_constraints(session)
            rebuild_zones(session, generated_at, include_external_summary)
            link_entities_to_zones(session, generated_at)
            zone_communications = rebuild_zone_communications(session, generated_at, rebuild_zone_relationships)
            update_zone_metrics(session)
            summary = collect_summary(session, generated_at, time.time() - start, zone_communications)
    write_json(SUMMARY_JSON, summary)
    return summary


def parse_args():
    parser = ArgumentParser(description="Construye topologia empresarial agregada desde scope de red.")
    parser.add_argument("--skip-external-summary", action="store_true")
    parser.add_argument("--no-rebuild-zone-relationships", action="store_true")
    return parser.parse_args()


def main():
    args = parse_args()
    summary = build_network_topology(
        include_external_summary=not args.skip_external_summary,
        rebuild_zone_relationships=not args.no_rebuild_zone_relationships,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
