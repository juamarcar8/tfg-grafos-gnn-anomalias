from __future__ import annotations

import argparse
import csv
import html
import json
import math
import os
import re
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common.network_scope import load_enterprise_context

OUTPUT_DIR = ROOT / "data" / "reports" / "analysis_report"
TABLES_DIR = OUTPUT_DIR / "tables"
FIGURES_DIR = OUTPUT_DIR / "figures"
INTERACTIVE_GRAPHS_DIR = OUTPUT_DIR / "interactive_graphs"

REPORT_MD = OUTPUT_DIR / "report.md"
REPORT_HTML = OUTPUT_DIR / "report.html"
REPORT_EXECUTIVE_HTML = OUTPUT_DIR / "informe.html"
REPORT_INTERACTIVE_HTML = OUTPUT_DIR / "report_interactive.html"
SUMMARY_JSON = OUTPUT_DIR / "report_summary.json"
DATA_JSON = OUTPUT_DIR / "report_data.json"

VALIDATION = "ANALYSIS REPORT OK"

BASELINE_MANIFEST = ROOT / "models" / "baselines" / "edge_autoencoder_baseline_v1" / "baseline_manifest.json"
PYG_INFERENCE_SUMMARY = ROOT / "data" / "gnn" / "fox_graph" / "pyg_gnn_v1_inference_summary.json"
PYG_V2_INFERENCE_SUMMARY = ROOT / "data" / "gnn" / "fox_graph" / "pyg_gnn_v2_inference_summary.json"
INTERNAL_MAPS_SUMMARY_JSON = ROOT / "data" / "analysis" / "graph_views" / "internal_communication_maps_summary.json"
SCENARIO_MAPS_SUMMARY_JSON = ROOT / "data" / "analysis" / "graph_views" / "scenario_communication_maps_summary.json"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def clean_text(value, default: str = "") -> str:
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def as_float(value, default: float = 0.0) -> float:
    if value is None:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def as_int(value, default: int = 0) -> int:
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def human_bytes(value) -> str:
    amount = as_float(value)
    units = ["B", "KB", "MB", "GB", "TB"]
    unit_index = 0
    while abs(amount) >= 1024 and unit_index < len(units) - 1:
        amount /= 1024
        unit_index += 1
    if unit_index == 0:
        return f"{int(amount)} {units[unit_index]}"
    return f"{amount:.2f} {units[unit_index]}"


def pct(part: int, total: int) -> float:
    return float(part / total) if total else 0.0


def rounded(value, digits: int = 4):
    if value is None:
        return None
    try:
        return round(float(value), digits)
    except (TypeError, ValueError):
        return value


def normalize_list(values) -> list[str]:
    if not values:
        return []
    normalized = []
    for value in values:
        text = clean_text(value)
        if text and text not in normalized:
            normalized.append(text)
    return normalized


def display(value, fallback: str = "No disponible") -> str:
    if isinstance(value, list):
        return ", ".join(value) if value else fallback
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def safe_filename(value: str, fallback: str = "graph") -> str:
    text = clean_text(value, fallback).lower()
    text = re.sub(r"[^a-z0-9_-]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("_")
    return text or fallback


def visual_graph_svg_filename(graph_id: str) -> str:
    safe = safe_filename(graph_id, "viz_graph")
    if safe.startswith("viz_internal_") or safe.startswith("viz_scenario_"):
        safe = safe.removeprefix("viz_")
    return f"{safe}.svg"


def relative_figure_path(path: Path) -> str:
    return path.relative_to(OUTPUT_DIR).as_posix()


def truncate_text(value, max_chars: int = 80) -> str:
    text = clean_text(value)
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 1].rstrip() + "…"


def wrap_text(value, max_chars: int = 22, max_lines: int = 4) -> list[str]:
    text = truncate_text(value, max_chars * max_lines)
    words = text.replace("\n", " ").split()
    if not words:
        return [""]
    lines = []
    current = ""
    for word in words:
        if len(word) > max_chars:
            chunks = [word[i : i + max_chars] for i in range(0, len(word), max_chars)]
        else:
            chunks = [word]
        for chunk in chunks:
            candidate = f"{current} {chunk}".strip()
            if len(candidate) <= max_chars:
                current = candidate
            else:
                if current:
                    lines.append(current)
                current = chunk
            if len(lines) >= max_lines:
                break
        if len(lines) >= max_lines:
            break
    if current and len(lines) < max_lines:
        lines.append(current)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
    return lines or [""]


def get_neo4j_driver():
    uri = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("Falta la variable de entorno NEO4J_PASSWORD para conectar con Neo4j.")
    return GraphDatabase.driver(uri, auth=(user, password))


def record_data(record):
    if record is None:
        return {}
    return record.data()


def run_query(session, query: str, **params) -> list[dict]:
    return [row.data() for row in session.run(query, **params)]


def collect_global_summary(session) -> dict:
    def scalar(query: str, key: str):
        return record_data(session.run(query).single()).get(key)

    data = {}
    for key, query in [
        ("devices", "MATCH (d:Device) RETURN count(d) AS value"),
        ("services", "MATCH (s:Service) RETURN count(s) AS value"),
        ("timeWindows", "MATCH (w:TimeWindow) RETURN count(w) AS value"),
        ("enterpriseAssets", "MATCH (d:Device:EnterpriseAsset) RETURN count(d) AS value"),
        ("protectedEnterpriseAssets", "MATCH (d:Device:ProtectedEnterpriseAsset) RETURN count(d) AS value"),
        ("knownScenarioAssets", "MATCH (d:Device:KnownScenarioAsset) RETURN count(d) AS value"),
        ("externalEndpoints", "MATCH (d:Device:ExternalEndpoint) RETURN count(d) AS value"),
        ("externalObservedEndpoints", "MATCH (d:Device:ExternalObservedEndpoint) RETURN count(d) AS value"),
        ("specialEndpoints", "MATCH (d:Device:SpecialEndpoint) RETURN count(d) AS value"),
        ("unknownObservedEndpoints", "MATCH (d:Device) WHERE d.assetScope = 'unknown_observed_endpoint' RETURN count(d) AS value"),
        ("privateObserved", "MATCH (d:Device) WHERE d.scope = 'private_observed' RETURN count(d) AS value"),
        ("unknownObserved", "MATCH (d:Device) WHERE d.scope = 'unknown_observed' RETURN count(d) AS value"),
        ("enterpriseServices", "MATCH (s:Service:EnterpriseService) RETURN count(s) AS value"),
        ("enterpriseServiceEndpointsObserved", "MATCH (s:Service:EnterpriseServiceEndpointObserved) RETURN count(s) AS value"),
        ("candidateEnterpriseServices", "MATCH (s:Service:CandidateEnterpriseService) RETURN count(s) AS value"),
        ("scannedPortEndpoints", "MATCH (s:Service:ScannedPortEndpoint) RETURN count(s) AS value"),
        ("externalServiceEndpoints", "MATCH (s:Service:ExternalServiceEndpoint) RETURN count(s) AS value"),
        ("externalServices", "MATCH (s:Service:ExternalServiceEndpoint) RETURN count(s) AS value"),
        ("specialServiceEndpoints", "MATCH (s:Service:SpecialServiceEndpoint) RETURN count(s) AS value"),
        ("specialServices", "MATCH (s:Service:SpecialServiceEndpoint) RETURN count(s) AS value"),
        ("unknownServiceEndpoints", "MATCH (s:Service) WHERE s.serviceScope = 'unknown_service_endpoint' RETURN count(s) AS value"),
        ("unknownServices", "MATCH (s:Service) WHERE s.serviceScope = 'unknown_service_endpoint' RETURN count(s) AS value"),
        ("scoredWindows", "MATCH (w:TimeWindow) WHERE w.gnnScoredRelationships IS NOT NULL RETURN count(w) AS value"),
        ("anomalyWindows", "MATCH (w:TimeWindow) WHERE coalesce(w.gnnHasAnomaly, false) = true RETURN count(w) AS value"),
    ]:
        data[key] = scalar(query, "value")
    data.update(
        record_data(
            session.run(
                """
                MATCH ()-[r:OBSERVED_IN_WINDOW]->()
                RETURN
                  count(r) AS observedRelationships,
                  sum(CASE WHEN r.gnnReconstructionError IS NOT NULL THEN 1 ELSE 0 END) AS scoredRelationships,
                  sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelationships,
                  collect(DISTINCT coalesce(r.gnnModelType, r.gnnModelVersion, 'unknown')) AS activeModelTypes,
                  sum(CASE WHEN r.baselineAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS baselineScoredRelationships,
                  sum(CASE WHEN r.pygGnnAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygScoredRelationships,
                  sum(CASE WHEN r.pygGnnAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygV1ScoredRelationships,
                  sum(CASE WHEN r.pygGnnV2AnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygV2ScoredRelationships,
                  max(r.gnnAnomalyScore) AS maxAnomalyScore,
                  avg(r.gnnAnomalyScore) AS meanAnomalyScore,
                  max(r.gnnAnomalyThreshold) AS anomalyThreshold
                """
            ).single()
        )
    )
    observed = as_int(data.get("observedRelationships"))
    anomalies = as_int(data.get("anomalyRelationships"))
    return {
        "devices": as_int(data.get("devices")),
        "services": as_int(data.get("services")),
        "observedIps": as_int(data.get("devices")),
        "enterpriseAssets": as_int(data.get("enterpriseAssets")),
        "protectedEnterpriseAssets": as_int(data.get("protectedEnterpriseAssets")),
        "knownScenarioAssets": as_int(data.get("knownScenarioAssets")),
        "externalEndpoints": as_int(data.get("externalEndpoints")),
        "externalObservedEndpoints": as_int(data.get("externalObservedEndpoints")),
        "specialEndpoints": as_int(data.get("specialEndpoints")),
        "unknownObservedEndpoints": as_int(data.get("unknownObservedEndpoints")),
        "privateObserved": as_int(data.get("privateObserved")),
        "unknownObserved": as_int(data.get("unknownObserved")),
        "observedServiceEndpoints": as_int(data.get("services")),
        "enterpriseServices": as_int(data.get("enterpriseServices")),
        "enterpriseServiceEndpointsObserved": as_int(data.get("enterpriseServiceEndpointsObserved")),
        "candidateEnterpriseServices": as_int(data.get("candidateEnterpriseServices")),
        "scannedPortEndpoints": as_int(data.get("scannedPortEndpoints")),
        "externalServiceEndpoints": as_int(data.get("externalServiceEndpoints")),
        "externalServices": as_int(data.get("externalServices")),
        "specialServiceEndpoints": as_int(data.get("specialServiceEndpoints")),
        "specialServices": as_int(data.get("specialServices")),
        "unknownServiceEndpoints": as_int(data.get("unknownServiceEndpoints")),
        "unknownServices": as_int(data.get("unknownServices")),
        "timeWindows": as_int(data.get("timeWindows")),
        "observedRelationships": observed,
        "scoredRelationships": as_int(data.get("scoredRelationships")),
        "anomalyRelationships": anomalies,
        "anomalyRate": pct(anomalies, observed),
        "activeModelType": clean_text((data.get("activeModelTypes") or ["unknown"])[0], "unknown"),
        "activeModelTypes": data.get("activeModelTypes") or [],
        "baselineScoredRelationships": as_int(data.get("baselineScoredRelationships")),
        "pygScoredRelationships": as_int(data.get("pygScoredRelationships")),
        "pygV1ScoredRelationships": as_int(data.get("pygV1ScoredRelationships")),
        "pygV2ScoredRelationships": as_int(data.get("pygV2ScoredRelationships")),
        "scoredWindows": as_int(data.get("scoredWindows")),
        "anomalyWindows": as_int(data.get("anomalyWindows")),
        "maxAnomalyScore": rounded(data.get("maxAnomalyScore"), 6),
        "meanAnomalyScore": rounded(data.get("meanAnomalyScore"), 6),
        "anomalyThreshold": rounded(data.get("anomalyThreshold"), 12),
    }


def collect_topology(session, top_n: int) -> dict:
    network_query = """
    MATCH (d:Device)
    WITH coalesce(d.contextNetwork, d.networkZone, d.scope, '') AS network
    WHERE trim(toString(network)) <> ''
    RETURN network, count(*) AS devices
    ORDER BY devices DESC, network ASC
    LIMIT $limit
    """
    role_query = """
    MATCH (d:Device)
    WITH coalesce(d.contextRole, '') AS role
    WHERE trim(toString(role)) <> ''
    RETURN role, count(*) AS devices
    ORDER BY devices DESC, role ASC
    LIMIT $limit
    """
    devices_query = """
    MATCH (d:Device)-[r:OBSERVED_IN_WINDOW]->()
    WHERE coalesce(d.isProtectedEnterpriseAsset, false) = true
       OR coalesce(d.isKnownScenarioAsset, false) = true
    RETURN
      d.ip AS ip,
      coalesce(d.contextRole, '') AS role,
      coalesce(d.contextNetwork, d.networkZone, d.scope, '') AS network,
      coalesce(d.assetScope, '') AS assetScope,
      coalesce(d.networkZone, '') AS networkZone,
      coalesce(d.scope, '') AS scope,
      count(r) AS observedRelationships,
      sum(coalesce(r.flows, 0)) AS flows,
      sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
      max(r.gnnAnomalyScore) AS maxScore
    ORDER BY observedRelationships DESC, anomalyCount DESC, ip ASC
    LIMIT $limit
    """
    services_query = """
    MATCH ()-[r:OBSERVED_IN_WINDOW]->(s:Service)
    WHERE coalesce(s.isCandidateEnterpriseService, false) = true
    RETURN
      s.id AS serviceId,
      coalesce(s.ip, '') AS serviceIp,
      coalesce(s.port, 0) AS port,
      coalesce(s.proto, r.proto, '') AS proto,
      coalesce(s.networkZone, '') AS networkZone,
      coalesce(s.serviceScope, '') AS serviceScope,
      coalesce(s.serviceKind, '') AS serviceKind,
      coalesce(s.observedWindows, 0) AS observedWindows,
      coalesce(s.uniqueSources, 0) AS uniqueSources,
      count(r) AS observedRelationships,
      sum(coalesce(r.flows, 0)) AS flows,
      sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
      max(r.gnnAnomalyScore) AS maxScore
    ORDER BY observedRelationships DESC, anomalyCount DESC, serviceId ASC
    LIMIT $limit
    """
    external_ips_query = """
    MATCH (d:Device)
    WHERE coalesce(d.isExternalObservedEndpoint, false) = true
    OPTIONAL MATCH (d)-[r:OBSERVED_IN_WINDOW]->()
    RETURN
      d.ip AS ip,
      coalesce(d.contextRole, '') AS role,
      coalesce(d.contextNetwork, d.networkZone, d.scope, '') AS network,
      coalesce(d.assetScope, '') AS assetScope,
      coalesce(d.networkZone, d.scope, '') AS networkZone,
      coalesce(d.scope, '') AS scope,
      count(r) AS observedRelationships,
      sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
      max(r.gnnAnomalyScore) AS maxScore
    ORDER BY observedRelationships DESC, anomalyCount DESC, ip ASC
    LIMIT $limit
    """
    external_services_query = """
    MATCH (s:Service)
    WHERE coalesce(s.isExternalServiceEndpoint, false) = true
    OPTIONAL MATCH ()-[r:OBSERVED_IN_WINDOW]->(s)
    RETURN
      s.id AS serviceId,
      coalesce(s.ip, '') AS serviceIp,
      coalesce(s.port, 0) AS port,
      coalesce(s.proto, r.proto, '') AS proto,
      coalesce(s.networkZone, s.serviceScope, '') AS networkZone,
      coalesce(s.serviceScope, '') AS serviceScope,
      coalesce(s.serviceKind, '') AS serviceKind,
      count(r) AS observedRelationships,
      sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
      max(r.gnnAnomalyScore) AS maxScore
    ORDER BY observedRelationships DESC, anomalyCount DESC, serviceId ASC
    LIMIT $limit
    """
    special_ips_query = """
    MATCH (d:Device)
    WHERE coalesce(d.isSpecialEndpoint, false) = true
    RETURN d.ip AS ip, coalesce(d.networkZone, d.scope, '') AS networkZone,
           coalesce(d.classificationSource, '') AS classificationSource
    ORDER BY ip ASC
    LIMIT $limit
    """
    special_services_query = """
    MATCH (s:Service)
    WHERE coalesce(s.isSpecialServiceEndpoint, false) = true
    RETURN s.id AS serviceId, coalesce(s.ip, '') AS serviceIp,
           coalesce(s.port, 0) AS port, coalesce(s.proto, '') AS proto,
           coalesce(s.networkZone, s.serviceScope, '') AS networkZone
    ORDER BY serviceId ASC
    LIMIT $limit
    """
    protected_assets_query = """
    MATCH (d:Device)
    WHERE coalesce(d.isProtectedEnterpriseAsset, false) = true
    OPTIONAL MATCH (d)-[r:OBSERVED_IN_WINDOW]->()
    RETURN d.ip AS ip, coalesce(d.contextRole, '') AS role, coalesce(d.contextNetwork, d.networkZone, d.scope, '') AS network,
           coalesce(d.assetScope, '') AS assetScope, coalesce(d.networkZone, '') AS networkZone,
           count(r) AS observedRelationships,
           sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
           max(r.gnnAnomalyScore) AS maxScore
    ORDER BY observedRelationships DESC, anomalyCount DESC, ip ASC
    LIMIT $limit
    """
    known_assets_query = """
    MATCH (d:Device)
    WHERE coalesce(d.isKnownScenarioAsset, false) = true
    OPTIONAL MATCH (d)-[r:OBSERVED_IN_WINDOW]->()
    RETURN d.ip AS ip, coalesce(d.contextRole, '') AS role, coalesce(d.contextNetwork, d.networkZone, d.scope, '') AS network,
           coalesce(d.assetScope, '') AS assetScope, coalesce(d.networkZone, '') AS networkZone,
           count(r) AS observedRelationships,
           sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
           max(r.gnnAnomalyScore) AS maxScore
    ORDER BY observedRelationships DESC, anomalyCount DESC, ip ASC
    LIMIT $limit
    """
    scanned_ports_query = """
    MATCH ()-[r:OBSERVED_IN_WINDOW]->(s:Service)
    WHERE coalesce(s.isScannedPortEndpoint, false) = true
    RETURN
      coalesce(s.ip, '') AS serviceIp,
      count(DISTINCT s.id) AS scannedPortEndpoints,
      count(r) AS observedRelationships,
      count(DISTINCT r.windowId) AS observedWindows,
      sum(coalesce(r.flows, 0)) AS flows,
      max(r.gnnAnomalyScore) AS maxScore,
      collect(DISTINCT s.port)[0..12] AS samplePorts,
      [] AS phases,
      [] AS labels
    ORDER BY scannedPortEndpoints DESC, observedRelationships DESC, serviceIp ASC
    LIMIT $limit
    """
    ports_query = """
    MATCH ()-[r:OBSERVED_IN_WINDOW]->(s:Service)
    WITH coalesce(s.port, 0) AS port,
         coalesce(s.proto, r.proto, '') AS proto,
         r
    RETURN
      port,
      proto,
      count(r) AS observedRelationships,
      sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
      max(r.gnnAnomalyScore) AS maxScore
    ORDER BY observedRelationships DESC, anomalyCount DESC, port ASC, proto ASC
    LIMIT $limit
    """
    return {
        "networks": run_query(session, network_query, limit=top_n),
        "roles": run_query(session, role_query, limit=top_n),
        "topDevices": normalize_rows(run_query(session, devices_query, limit=top_n)),
        "topServices": normalize_rows(run_query(session, services_query, limit=top_n)),
        "protectedAssets": normalize_rows(run_query(session, protected_assets_query, limit=top_n)),
        "knownScenarioAssets": normalize_rows(run_query(session, known_assets_query, limit=top_n)),
        "candidateEnterpriseServices": normalize_rows(run_query(session, services_query, limit=top_n)),
        "scannedPorts": normalize_rows(run_query(session, scanned_ports_query, limit=top_n)),
        "externalEndpoints": normalize_rows(run_query(session, external_ips_query, limit=top_n)),
        "externalServices": normalize_rows(run_query(session, external_services_query, limit=top_n)),
        "specialEndpoints": normalize_rows(run_query(session, special_ips_query, limit=top_n)),
        "specialServices": normalize_rows(run_query(session, special_services_query, limit=top_n)),
        "topPortsProtocols": normalize_rows(run_query(session, ports_query, limit=top_n)),
    }


def collect_top_anomalies(session, top_n: int) -> list[dict]:
    query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.gnnIsAnomaly, false) = true
    OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
    RETURN
      src.ip AS srcIp,
      coalesce(src.contextRole, '') AS srcContextRole,
      coalesce(src.contextNetwork, src.networkZone, src.scope, '') AS srcContextNetwork,
      coalesce(src.scope, '') AS srcScope,
      coalesce(src.assetScope, '') AS srcAssetScope,
      coalesce(src.networkZone, '') AS sourceNetworkZone,
      svc.id AS serviceId,
      coalesce(svc.ip, '') AS serviceIp,
      coalesce(svc.port, 0) AS port,
      coalesce(svc.proto, r.proto, '') AS proto,
      coalesce(svc.serviceScope, '') AS serviceScope,
      coalesce(svc.serviceKind, '') AS serviceKind,
      r.windowId AS windowId,
      coalesce(w.start, '') AS windowStart,
      coalesce(w.end, '') AS windowEnd,
      '' AS phase,
      '' AS label,
      r.gnnReconstructionError AS reconstructionError,
      r.gnnAnomalyThreshold AS threshold,
      r.gnnAnomalyScore AS score,
      coalesce(r.flows, 0) AS flows,
      coalesce(r.totalBytes, 0) AS bytes,
      coalesce(r.totalPackets, 0) AS packets
    ORDER BY score DESC, srcIp ASC, serviceId ASC, windowId ASC
    LIMIT $limit
    """
    return normalize_rows(run_query(session, query, limit=top_n))


def collect_suspicious_ips(session, top_n: int) -> list[dict]:
    query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.gnnIsAnomaly, false) = true
    RETURN
      src.ip AS ip,
      coalesce(src.contextRole, '') AS role,
      coalesce(src.contextNetwork, src.networkZone, src.scope, '') AS network,
      coalesce(src.scope, '') AS scope,
      coalesce(src.assetScope, '') AS assetScope,
      coalesce(src.networkZone, '') AS networkZone,
      count(r) AS anomalyCount,
      max(r.gnnAnomalyScore) AS maxScore,
      avg(r.gnnAnomalyScore) AS meanScore,
      count(DISTINCT svc.id) AS uniqueServices,
      [] AS phases,
      [] AS labels
    ORDER BY anomalyCount DESC, maxScore DESC, ip ASC
    LIMIT $limit
    """
    return normalize_rows(run_query(session, query, limit=top_n))


def collect_affected_services(session, top_n: int) -> list[dict]:
    query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.gnnIsAnomaly, false) = true
    RETURN
      svc.id AS serviceId,
      coalesce(svc.ip, '') AS serviceIp,
      coalesce(svc.port, 0) AS port,
      coalesce(svc.proto, r.proto, '') AS proto,
      coalesce(svc.serviceScope, '') AS serviceScope,
      coalesce(svc.serviceKind, '') AS serviceKind,
      coalesce(svc.networkZone, '') AS networkZone,
      count(r) AS anomalyCount,
      count(DISTINCT src.ip) AS uniqueSources,
      max(r.gnnAnomalyScore) AS maxScore,
      avg(r.gnnAnomalyScore) AS meanScore,
      [] AS phases,
      [] AS labels
    ORDER BY anomalyCount DESC, maxScore DESC, serviceId ASC
    LIMIT $limit
    """
    return normalize_rows(run_query(session, query, limit=top_n))


def build_subnet_groups_from_context() -> list[dict]:
    colors = {
        "intranet": "#FACC15",
        "dmz": "#A855F7",
        "external_internet": "#94A3B8",
        "internet": "#94A3B8",
    }
    descriptions = {
        "intranet": "Red interna de la empresa.",
        "dmz": "Zona desmilitarizada con servicios publicados.",
        "external_internet": "Red externa observada del escenario.",
        "internet": "Red externa observada del escenario.",
    }
    context = load_enterprise_context()
    groups = []
    for key, data in (context.get("subnets") or {}).items():
        if not isinstance(data, dict):
            continue
        prefix = clean_text(data.get("prefix"))
        if not prefix:
            continue
        groups.append(
            {
                "key": clean_text(key),
                "title": clean_text(data.get("title"), key.upper()),
                "prefixes": (prefix,),
                "description": descriptions.get(clean_text(key), clean_text(data.get("description"), "")),
                "color": colors.get(clean_text(key), "#94A3B8"),
            }
        )
    if groups:
        return groups
    return [
        {"key": "intranet", "title": "INTRANET", "prefixes": ("10.35.",), "description": "Red interna de la empresa.", "color": "#FACC15"},
        {"key": "dmz", "title": "DMZ", "prefixes": ("172.17.",), "description": "Zona desmilitarizada.", "color": "#A855F7"},
        {"key": "external_internet", "title": "INTERNET EXTERNO", "prefixes": ("192.168.",), "description": "Red externa observada.", "color": "#94A3B8"},
    ]


SUBNET_GROUPS = build_subnet_groups_from_context()

SUBNET_GROUP_BY_KEY = {item["key"]: item for item in SUBNET_GROUPS}


def subnet_group_for_ip(ip: str) -> str:
    value = clean_text(ip)
    for group in SUBNET_GROUPS:
        if any(value.startswith(prefix) for prefix in group["prefixes"]):
            return group["key"]
    return "other"


def subnet_title(group_key: str) -> str:
    if group_key == "other":
        return "OTRAS"
    return SUBNET_GROUP_BY_KEY.get(group_key, {}).get("title", group_key.upper())


def subnet_prefix_label(group_key: str) -> str:
    if group_key == "other":
        return "otras"
    prefixes = SUBNET_GROUP_BY_KEY.get(group_key, {}).get("prefixes", ())
    return ", ".join(prefix + "*" for prefix in prefixes)


def service_label_from_row(row: dict) -> str:
    service_ip = clean_text(row.get("serviceIp"))
    port = row.get("port")
    proto = clean_text(row.get("proto"))
    if service_ip and port not in (None, "") and proto:
        return f"{service_ip}:{port}/{proto}"
    return clean_text(row.get("serviceId"), "service")


def communication_node_id(kind: str, value: str) -> str:
    return f"{kind}:{clean_text(value)}"


def communication_edge_key(row: dict) -> str:
    return f"{clean_text(row.get('srcIp'))}|{clean_text(row.get('serviceId'))}"


def add_display_fields(row: dict) -> dict:
    enriched = dict(row)
    enriched["sourceGroup"] = subnet_group_for_ip(row.get("srcIp"))
    enriched["serviceGroup"] = subnet_group_for_ip(row.get("serviceIp"))
    enriched["sourceGroupTitle"] = subnet_title(enriched["sourceGroup"])
    enriched["serviceGroupTitle"] = subnet_title(enriched["serviceGroup"])
    enriched["bytesHuman"] = human_bytes(row.get("bytes"))
    enriched["totalBytesHuman"] = enriched["bytesHuman"]
    enriched["serviceLabel"] = service_label_from_row(row)
    enriched["relationKey"] = communication_edge_key(row)
    enriched["pygV2Anomaly"] = as_int(row.get("pygV2AnomalyCount")) > 0
    enriched["caption"] = enriched["bytesHuman"]
    return enriched


def collect_confirmed_communication_report(session, top_n: int) -> dict:
    source_query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.totalBytes, 0) > 0
      AND src.ip IS NOT NULL
      AND trim(toString(src.ip)) <> ''
    RETURN
      src.ip AS ip,
      coalesce(src.contextRole, '') AS role,
      coalesce(src.contextNetwork, src.networkZone, src.scope, '') AS network,
      coalesce(src.assetScope, '') AS assetScope,
      coalesce(src.networkZone, '') AS networkZone,
      count(DISTINCT svc.id) AS uniqueServices,
      sum(coalesce(r.flows, 0)) AS flows,
      sum(coalesce(r.totalBytes, 0)) AS bytes,
      sum(coalesce(r.totalPackets, 0)) AS packets,
      count(DISTINCT r.windowId) AS windows,
      sum(CASE WHEN coalesce(r.pygGnnV2IsAnomaly, r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS pygV2AnomalyCount,
      max(coalesce(r.pygGnnV2AnomalyScore, r.gnnAnomalyScore, 0.0)) AS maxPygV2Score
    ORDER BY bytes DESC, ip ASC
    """
    edge_query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.totalBytes, 0) > 0
      AND src.ip IS NOT NULL
      AND svc.ip IS NOT NULL
      AND trim(toString(src.ip)) <> ''
      AND trim(toString(svc.ip)) <> ''
    OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
    RETURN
      src.ip AS srcIp,
      coalesce(src.contextRole, '') AS srcContextRole,
      coalesce(src.contextNetwork, src.networkZone, src.scope, '') AS srcContextNetwork,
      coalesce(src.assetScope, '') AS srcAssetScope,
      coalesce(src.networkZone, '') AS sourceNetworkZone,
      svc.id AS serviceId,
      coalesce(svc.ip, '') AS serviceIp,
      coalesce(svc.port, 0) AS port,
      coalesce(svc.proto, r.proto, '') AS proto,
      coalesce(svc.serviceScope, '') AS serviceScope,
      coalesce(svc.serviceKind, '') AS serviceKind,
      coalesce(svc.networkZone, '') AS serviceNetworkZone,
      count(r) AS observedRelations,
      sum(coalesce(r.flows, 0)) AS flows,
      sum(coalesce(r.totalBytes, 0)) AS bytes,
      sum(coalesce(r.totalPackets, 0)) AS packets,
      count(DISTINCT r.windowId) AS windows,
      min(coalesce(w.start, '')) AS firstSeen,
      max(coalesce(w.end, '')) AS lastSeen,
      sum(CASE WHEN coalesce(r.pygGnnV2IsAnomaly, r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS pygV2AnomalyCount,
      max(coalesce(r.pygGnnV2AnomalyScore, r.gnnAnomalyScore, 0.0)) AS maxPygV2Score,
      avg(CASE WHEN coalesce(r.pygGnnV2IsAnomaly, r.gnnIsAnomaly, false) = true THEN coalesce(r.pygGnnV2AnomalyScore, r.gnnAnomalyScore, 0.0) ELSE NULL END) AS meanPygV2AnomalyScore,
      [] AS phases,
      [] AS labels
    ORDER BY bytes DESC, pygV2AnomalyCount DESC, maxPygV2Score DESC, srcIp ASC, serviceId ASC
    """
    anomaly_ip_query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.totalBytes, 0) > 0
      AND coalesce(r.pygGnnV2IsAnomaly, r.gnnIsAnomaly, false) = true
      AND src.ip IS NOT NULL
    RETURN
      src.ip AS ip,
      coalesce(src.contextRole, '') AS role,
      coalesce(src.contextNetwork, src.networkZone, src.scope, '') AS network,
      count(r) AS anomalyRelations,
      sum(coalesce(r.flows, 0)) AS flows,
      sum(coalesce(r.totalBytes, 0)) AS bytes,
      count(DISTINCT svc.id) AS uniqueServices,
      max(coalesce(r.pygGnnV2AnomalyScore, r.gnnAnomalyScore, 0.0)) AS maxScore,
      [] AS phases,
      [] AS labels
    ORDER BY anomalyRelations DESC, maxScore DESC, bytes DESC, ip ASC
    LIMIT $limit
    """
    anomaly_service_query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.totalBytes, 0) > 0
      AND coalesce(r.pygGnnV2IsAnomaly, r.gnnIsAnomaly, false) = true
      AND svc.id IS NOT NULL
    RETURN
      svc.id AS serviceId,
      coalesce(svc.ip, '') AS serviceIp,
      coalesce(svc.port, 0) AS port,
      coalesce(svc.proto, r.proto, '') AS proto,
      coalesce(svc.serviceScope, '') AS serviceScope,
      coalesce(svc.serviceKind, '') AS serviceKind,
      count(r) AS anomalyRelations,
      count(DISTINCT src.ip) AS uniqueSources,
      sum(coalesce(r.flows, 0)) AS flows,
      sum(coalesce(r.totalBytes, 0)) AS bytes,
      max(coalesce(r.pygGnnV2AnomalyScore, r.gnnAnomalyScore, 0.0)) AS maxScore,
      [] AS phases,
      [] AS labels
    ORDER BY anomalyRelations DESC, maxScore DESC, bytes DESC, serviceId ASC
    LIMIT $limit
    """
    timeline_query = """
    MATCH (w:TimeWindow)
    OPTIONAL MATCH ()-[r:OBSERVED_IN_WINDOW]->()
    WHERE r.windowId = w.windowId
    WITH w, r
    RETURN
      w.windowId AS windowId,
      coalesce(w.start, '') AS start,
      coalesce(w.end, '') AS end,
      sum(CASE WHEN r IS NOT NULL AND coalesce(r.pygGnnV2IsAnomaly, r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelations,
      sum(CASE WHEN r IS NOT NULL AND coalesce(r.pygGnnV2IsAnomaly, r.gnnIsAnomaly, false) = true THEN coalesce(r.flows, 0) ELSE 0 END) AS anomalyFlowCount,
      sum(CASE WHEN r IS NOT NULL AND coalesce(r.pygGnnV2IsAnomaly, r.gnnIsAnomaly, false) = true THEN coalesce(r.totalBytes, 0) ELSE 0 END) AS anomalyBytes,
      max(CASE WHEN r IS NOT NULL THEN coalesce(r.pygGnnV2AnomalyScore, r.gnnAnomalyScore, 0.0) ELSE 0.0 END) AS maxScore,
      [] AS phases
    ORDER BY start ASC, windowId ASC
    """
    top_windows_query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.totalBytes, 0) > 0
      AND coalesce(r.pygGnnV2IsAnomaly, r.gnnIsAnomaly, false) = true
    OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
    RETURN
      r.windowId AS windowId,
      coalesce(w.start, '') AS start,
      coalesce(w.end, '') AS end,
      count(r) AS anomalyRelations,
      sum(coalesce(r.flows, 0)) AS anomalyFlowCount,
      sum(coalesce(r.totalBytes, 0)) AS anomalyBytes,
      count(DISTINCT src.ip) AS uniqueSources,
      count(DISTINCT svc.id) AS uniqueServices,
      max(coalesce(r.pygGnnV2AnomalyScore, r.gnnAnomalyScore, 0.0)) AS maxScore,
      [] AS phases
    ORDER BY anomalyRelations DESC, maxScore DESC, windowId ASC
    LIMIT $limit
    """

    source_rows = [add_source_display_fields(row) for row in normalize_rows(run_query(session, source_query))]
    raw_edges = [add_display_fields(row) for row in normalize_rows(run_query(session, edge_query))]
    confirmed_edges = [
        row for row in raw_edges
        if row["sourceGroup"] != "other" and row["serviceGroup"] != "other"
    ]
    group_totals = build_source_group_totals(source_rows)
    known_edges = sorted(
        confirmed_edges,
        key=lambda row: (as_int(row.get("pygV2AnomalyCount")) > 0, as_float(row.get("maxPygV2Score")), as_float(row.get("bytes"))),
        reverse=True,
    )
    top_relation_rows = sorted(confirmed_edges, key=lambda row: as_float(row.get("bytes")), reverse=True)[:150]
    top_anomaly_rows = [row for row in known_edges if row.get("pygV2Anomaly")][:150]
    anomaly_ips = [add_anomaly_display_fields(row) for row in normalize_rows(run_query(session, anomaly_ip_query, limit=top_n))]
    anomaly_services = [add_anomaly_service_display_fields(row) for row in normalize_rows(run_query(session, anomaly_service_query, limit=top_n))]
    timeline = [add_timeline_display_fields(row) for row in normalize_rows(run_query(session, timeline_query))]
    top_windows = [add_timeline_display_fields(row) for row in normalize_rows(run_query(session, top_windows_query, limit=max(top_n, 20)))]

    return {
        "available": bool(source_rows),
        "subnetGroups": group_totals,
        "sourceIps": sorted(source_rows, key=lambda row: (subnet_group_order(row["sourceGroup"]), -as_float(row.get("bytes")), row.get("ip", ""))),
        "confirmedEdgesCandidateCount": len(confirmed_edges),
        "confirmedEdgesTable": top_relation_rows,
        "pygV2AnomalyEdgesTable": top_anomaly_rows,
        "graphs": build_informe_graph_specs(confirmed_edges),
        "anomalousIps": anomaly_ips,
        "anomalousServices": anomaly_services,
        "timeline": timeline,
        "topWindows": top_windows,
        "modelType": "pyg_gnn_v2",
        "notes": [
            "Se filtran comunicaciones con totalBytes > 0 para evitar escaneos sin intercambio de datos.",
            "Las subredes se agrupan por prefijo conocido del escenario, sin hardcodear IPs individuales.",
            "Las relaciones rojas indican comunicaciones con al menos una relación marcada como anómala por pyg_gnn_v2.",
        ],
    }


def add_source_display_fields(row: dict) -> dict:
    enriched = dict(row)
    enriched["sourceGroup"] = subnet_group_for_ip(row.get("ip"))
    enriched["sourceGroupTitle"] = subnet_title(enriched["sourceGroup"])
    enriched["prefix"] = subnet_prefix_label(enriched["sourceGroup"])
    enriched["bytesHuman"] = human_bytes(row.get("bytes"))
    enriched["pygV2Anomaly"] = as_int(row.get("pygV2AnomalyCount")) > 0
    return enriched


def add_anomaly_display_fields(row: dict) -> dict:
    enriched = dict(row)
    enriched["sourceGroup"] = subnet_group_for_ip(row.get("ip"))
    enriched["sourceGroupTitle"] = subnet_title(enriched["sourceGroup"])
    enriched["bytesHuman"] = human_bytes(row.get("bytes"))
    return enriched


def add_anomaly_service_display_fields(row: dict) -> dict:
    enriched = dict(row)
    enriched["serviceLabel"] = service_label_from_row(row)
    enriched["serviceGroup"] = subnet_group_for_ip(row.get("serviceIp"))
    enriched["serviceGroupTitle"] = subnet_title(enriched["serviceGroup"])
    enriched["bytesHuman"] = human_bytes(row.get("bytes"))
    return enriched


def add_timeline_display_fields(row: dict) -> dict:
    enriched = dict(row)
    enriched["anomalyBytesHuman"] = human_bytes(row.get("anomalyBytes"))
    return enriched


def subnet_group_order(group_key: str) -> int:
    order = {group["key"]: index for index, group in enumerate(SUBNET_GROUPS)}
    return order.get(group_key, len(SUBNET_GROUPS))


def build_source_group_totals(source_rows: list[dict]) -> list[dict]:
    grouped = {
        group["key"]: {
            "group": group["key"],
            "title": group["title"],
            "prefix": subnet_prefix_label(group["key"]),
            "activeIps": 0,
            "flows": 0,
            "bytes": 0,
            "packets": 0,
            "anomalousIps": 0,
        }
        for group in SUBNET_GROUPS
    }
    grouped["other"] = {
        "group": "other",
        "title": "OTRAS",
        "prefix": "otras",
        "activeIps": 0,
        "flows": 0,
        "bytes": 0,
        "packets": 0,
        "anomalousIps": 0,
    }
    for row in source_rows:
        group_key = row["sourceGroup"]
        item = grouped.setdefault(
            group_key,
            {
                "group": group_key,
                "title": subnet_title(group_key),
                "prefix": subnet_prefix_label(group_key),
                "activeIps": 0,
                "flows": 0,
                "bytes": 0,
                "packets": 0,
                "anomalousIps": 0,
            },
        )
        item["activeIps"] += 1
        item["flows"] += as_int(row.get("flows"))
        item["bytes"] += as_int(row.get("bytes"))
        item["packets"] += as_int(row.get("packets"))
        if row.get("pygV2Anomaly"):
            item["anomalousIps"] += 1
    totals = sorted(grouped.values(), key=lambda item: subnet_group_order(item["group"]))
    total_row = {
        "group": "total",
        "title": "TOTAL",
        "prefix": "",
        "activeIps": sum(as_int(item.get("activeIps")) for item in totals),
        "flows": sum(as_int(item.get("flows")) for item in totals),
        "bytes": sum(as_int(item.get("bytes")) for item in totals),
        "packets": sum(as_int(item.get("packets")) for item in totals),
        "anomalousIps": sum(as_int(item.get("anomalousIps")) for item in totals),
    }
    for item in totals + [total_row]:
        item["bytesHuman"] = human_bytes(item["bytes"])
    return totals + [total_row]


def build_informe_graph_specs(edges: list[dict]) -> list[dict]:
    specs = [
        {
            "graphId": "confirmed_communications_general",
            "title": "Comunicaciones reales entre subredes conocidas",
            "description": "Relaciones Device -> Service con bytes > 0. Las etiquetas de relación muestran bytes agregados.",
            "mode": "general",
            "group": "",
            "highlightAnomalies": False,
            "maxEdges": 90,
        },
        {
            "graphId": "confirmed_communications_general_gnn_v2",
            "title": "Comunicaciones reales con anomalías GNN v2",
            "description": "Mismo mapa general; las relaciones rojas tienen al menos una observación marcada como anómala por pyg_gnn_v2.",
            "mode": "general",
            "group": "",
            "highlightAnomalies": True,
            "maxEdges": 90,
        },
    ]
    for group in SUBNET_GROUPS:
        specs.append(
            {
                "graphId": f"confirmed_communications_{group['key']}",
                "title": f"Comunicaciones reales - {group['title']}",
                "description": f"Servicios consumidos desde {group['title']} ({subnet_prefix_label(group['key'])}) con bytes > 0.",
                "mode": "subnet",
                "group": group["key"],
                "highlightAnomalies": True,
                "maxEdges": 80,
            }
        )
    for spec in specs:
        selected = select_informe_graph_edges(
            edges,
            group=spec["group"],
            highlight_anomalies=spec["highlightAnomalies"],
            max_edges=spec["maxEdges"],
        )
        spec["candidateEdges"] = len([
            row for row in edges
            if not spec["group"] or row["sourceGroup"] == spec["group"]
        ])
        spec["selectedEdges"] = len(selected)
        spec["nodes"] = count_informe_graph_nodes(selected)
        spec["edges"] = selected
        spec["svg"] = render_informe_graph_svg(spec, selected)
    return specs


def select_informe_graph_edges(edges: list[dict], group: str, highlight_anomalies: bool, max_edges: int) -> list[dict]:
    filtered = [
        row for row in edges
        if (not group or row["sourceGroup"] == group)
        and row["sourceGroup"] != "other"
        and row["serviceGroup"] != "other"
    ]
    anomaly_rows = [
        row for row in filtered
        if row.get("pygV2Anomaly")
    ]
    selected = {}
    if highlight_anomalies:
        for row in sorted(anomaly_rows, key=lambda item: (as_float(item.get("maxPygV2Score")), as_float(item.get("bytes"))), reverse=True):
            selected.setdefault(row["relationKey"], row)
            if len(selected) >= max_edges:
                break
    for row in sorted(filtered, key=lambda item: (as_float(item.get("bytes")), as_float(item.get("maxPygV2Score"))), reverse=True):
        selected.setdefault(row["relationKey"], row)
        if len(selected) >= max_edges:
            break
    return list(selected.values())


def count_informe_graph_nodes(edges: list[dict]) -> int:
    node_ids = set()
    for row in edges:
        node_ids.add(communication_node_id("device", row.get("srcIp")))
        node_ids.add(communication_node_id("service", row.get("serviceId")))
    return len(node_ids)


def informe_edge_width(row: dict) -> float:
    total_bytes = max(as_float(row.get("bytes")), 1.0)
    return max(1.6, min(7.5, 1.2 + math.log10(total_bytes + 1) * 0.72))


def informe_node_label(node: dict) -> str:
    if node["kind"] == "service":
        return service_label_from_row(node["row"])
    return clean_text(node["id_value"], "device")


def build_informe_nodes(edges: list[dict]) -> dict[str, dict]:
    nodes = {}
    for row in edges:
        device_id = communication_node_id("device", row.get("srcIp"))
        nodes.setdefault(
            device_id,
            {
                "id": device_id,
                "kind": "device",
                "id_value": row.get("srcIp"),
                "group": row.get("sourceGroup"),
                "role": row.get("srcContextRole"),
                "network": row.get("srcContextNetwork"),
                "bytes": 0,
                "row": row,
            },
        )
        nodes[device_id]["bytes"] += as_int(row.get("bytes"))
        service_id = communication_node_id("service", row.get("serviceId"))
        nodes.setdefault(
            service_id,
            {
                "id": service_id,
                "kind": "service",
                "id_value": row.get("serviceId"),
                "group": row.get("serviceGroup"),
                "role": row.get("serviceKind"),
                "network": row.get("serviceNetworkZone"),
                "bytes": 0,
                "row": row,
            },
        )
        nodes[service_id]["bytes"] += as_int(row.get("bytes"))
    return nodes


def graph_group_columns(mode: str, group: str) -> list[str]:
    if mode == "subnet" and group:
        return [group, "services"]
    return [item["key"] for item in SUBNET_GROUPS]


def render_informe_graph_svg(spec: dict, edges: list[dict]) -> str:
    nodes = build_informe_nodes(edges)
    columns = graph_group_columns(spec.get("mode", "general"), spec.get("group", ""))
    if spec.get("mode") == "subnet":
        column_titles = {
            spec.get("group"): f"Devices {subnet_title(spec.get('group'))}",
            "services": "Services consumidos",
        }
    else:
        column_titles = {group["key"]: group["title"] for group in SUBNET_GROUPS}

    nodes_by_column = {column: [] for column in columns}
    for node in nodes.values():
        if spec.get("mode") == "subnet":
            column = spec.get("group") if node["kind"] == "device" else "services"
        else:
            column = node.get("group")
        if column in nodes_by_column:
            nodes_by_column[column].append(node)
    for column in nodes_by_column:
        nodes_by_column[column].sort(key=lambda item: (-as_int(item.get("bytes")), item["kind"], informe_node_label(item)))

    width = 1180 if len(columns) >= 3 else 980
    max_rows = max([len(items) for items in nodes_by_column.values()] + [1])
    height = max(560, 180 + max_rows * 72)
    left_margin = 95
    usable_width = width - 2 * left_margin
    col_gap = usable_width / max(len(columns) - 1, 1)
    x_by_column = {column: left_margin + index * col_gap for index, column in enumerate(columns)}
    top_y = 170
    positions = {}
    for column, items in nodes_by_column.items():
        gap = max(58, min(92, (height - 250) / max(len(items) - 1, 1)))
        for index, node in enumerate(items):
            x = x_by_column[column]
            if spec.get("mode") == "subnet":
                x = 160 if node["kind"] == "device" else width - 180
            else:
                x += -48 if node["kind"] == "device" else 48
            positions[node["id"]] = (x, top_y + index * gap)

    title = clean_text(spec.get("title"), "Comunicaciones reales")
    description = clean_text(spec.get("description"), "")
    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{html.escape(title)}">',
        '<defs><marker id="arrow-info" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b"/></marker></defs>',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="28" y="34" font-size="23" font-weight="800" fill="#0f172a">{html.escape(truncate_text(title, 105))}</text>',
        f'<text x="28" y="58" font-size="13" fill="#475569">{html.escape(truncate_text(description, 150))}</text>',
        f'<text x="28" y="80" font-size="12" fill="#64748b">Relaciones reales con bytes > 0 · candidatas={spec.get("candidateEdges", 0)} · mostradas={spec.get("selectedEdges", 0)} · nodos={spec.get("nodes", 0)}</text>',
        '<rect x="28" y="98" width="18" height="18" rx="5" fill="#FACC15" stroke="#A16207"/>',
        '<text x="52" y="112" font-size="12" fill="#334155">Device origen</text>',
        '<rect x="170" y="98" width="18" height="18" rx="5" fill="#2563EB" stroke="#1E3A8A"/>',
        '<text x="194" y="112" font-size="12" fill="#334155">Service confirmado</text>',
        '<line x1="355" y1="107" x2="420" y2="107" stroke="#DC2626" stroke-width="4" marker-end="url(#arrow-info)"/>',
        '<text x="430" y="112" font-size="12" fill="#334155">Relación anómala PyG v2</text>',
    ]
    for column in columns:
        x = x_by_column[column]
        svg_parts.append(
            f'<text x="{x:.1f}" y="145" text-anchor="middle" font-size="13" font-weight="800" fill="#334155">{html.escape(column_titles.get(column, column.upper()))}</text>'
        )
        svg_parts.append(
            f'<line x1="{x:.1f}" y1="154" x2="{x:.1f}" y2="{height - 42}" stroke="#e2e8f0" stroke-width="1"/>'
        )

    for row in sorted(edges, key=lambda item: as_float(item.get("bytes"))):
        src_id = communication_node_id("device", row.get("srcIp"))
        dst_id = communication_node_id("service", row.get("serviceId"))
        if src_id not in positions or dst_id not in positions:
            continue
        x1, y1 = positions[src_id]
        x2, y2 = positions[dst_id]
        anomalous = bool(row.get("pygV2Anomaly"))
        stroke = "#DC2626" if anomalous and spec.get("highlightAnomalies") else "#94A3B8"
        opacity = "0.9" if anomalous else "0.72"
        width_value = informe_edge_width(row)
        svg_parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{stroke}" stroke-width="{width_value:.1f}" opacity="{opacity}" marker-end="url(#arrow-info)"/>'
        )
        label_x = (x1 + x2) / 2
        label_y = (y1 + y2) / 2 - 6
        svg_parts.append(
            f'<rect x="{label_x - 44:.1f}" y="{label_y - 14:.1f}" width="88" height="19" rx="4" fill="#ffffff" stroke="#e2e8f0" opacity="0.94"/>'
            f'<text x="{label_x:.1f}" y="{label_y:.1f}" text-anchor="middle" font-size="10" font-weight="800" fill="#334155">{html.escape(truncate_text(row.get("bytesHuman"), 15))}</text>'
        )

    for node in nodes.values():
        if node["id"] not in positions:
            continue
        x, y = positions[node["id"]]
        is_service = node["kind"] == "service"
        fill = "#2563EB" if is_service else "#FACC15"
        stroke = "#1E3A8A" if is_service else "#A16207"
        text_fill = "#ffffff" if is_service else "#0f172a"
        label = informe_node_label(node)
        lines = wrap_text(label, max_chars=22 if is_service else 18, max_lines=3)
        if is_service:
            width_node = 150
            height_node = 58
            svg_parts.append(
                f'<rect x="{x - width_node/2:.1f}" y="{y - height_node/2:.1f}" width="{width_node}" height="{height_node}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            )
        else:
            svg_parts.append(
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="48" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            )
        kind_label = "Service" if is_service else "Device"
        svg_parts.append(
            f'<text x="{x:.1f}" y="{y - 24:.1f}" text-anchor="middle" font-size="10" font-weight="700" fill="{text_fill}">{kind_label}</text>'
        )
        start_y = y - (len(lines) - 1) * 7
        for index, line in enumerate(lines):
            svg_parts.append(
                f'<text x="{x:.1f}" y="{start_y + index * 14:.1f}" text-anchor="middle" font-size="11" font-weight="800" fill="{text_fill}">{html.escape(line)}</text>'
            )
    svg_parts.append("</svg>")
    return "".join(svg_parts)


def render_timeline_svg(timeline_rows: list[dict]) -> str:
    rows = timeline_rows or []
    width = 1120
    height = 300
    if not rows:
        return '<svg xmlns="http://www.w3.org/2000/svg" width="1120" height="180"><rect width="100%" height="100%" fill="#fff"/><text x="24" y="40" font-size="18" fill="#334155">No hay timeline disponible.</text></svg>'
    bins_count = min(160, max(1, len(rows)))
    bins = [{"anomalyFlowCount": 0, "anomalyRelations": 0, "maxScore": 0.0, "start": "", "end": ""} for _ in range(bins_count)]
    for index, row in enumerate(rows):
        bin_index = min(bins_count - 1, int(index * bins_count / max(len(rows), 1)))
        current = bins[bin_index]
        current["anomalyFlowCount"] += as_int(row.get("anomalyFlowCount", row.get("anomalyRelations")))
        current["anomalyRelations"] += as_int(row.get("anomalyRelations"))
        current["maxScore"] = max(as_float(current.get("maxScore")), as_float(row.get("maxScore")))
        if not current["start"]:
            current["start"] = clean_text(row.get("start"))
        current["end"] = clean_text(row.get("end"))
    max_count = max(as_int(item.get("anomalyFlowCount")) for item in bins) or 1
    chart_left = 52
    chart_top = 64
    chart_width = width - 100
    chart_height = 170
    bar_width = max(2.0, chart_width / bins_count)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<text x="24" y="32" font-size="21" font-weight="800" fill="#0f172a">Línea temporal de anomalías PyG v2</text>',
        '<text x="24" y="52" font-size="12" fill="#64748b">Cada barra agrupa ventanas consecutivas desde el inicio del dataset. Eje Y: flujos en relaciones marcadas como anómalas.</text>',
        f'<line x1="{chart_left}" y1="{chart_top + chart_height}" x2="{chart_left + chart_width}" y2="{chart_top + chart_height}" stroke="#cbd5e1"/>',
    ]
    for index, item in enumerate(bins):
        value = as_int(item.get("anomalyFlowCount"))
        bar_h = (value / max_count) * chart_height if value else 1
        x = chart_left + index * bar_width
        y = chart_top + chart_height - bar_h
        fill = "#DC2626" if value else "#CBD5E1"
        parts.append(f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(1.0, bar_width - 1):.1f}" height="{bar_h:.1f}" fill="{fill}" opacity="0.82"/>')
    top_bins = sorted(enumerate(bins), key=lambda pair: as_int(pair[1].get("anomalyFlowCount")), reverse=True)[:5]
    for rank, (index, item) in enumerate(top_bins, start=1):
        if as_int(item.get("anomalyFlowCount")) <= 0:
            continue
        x = chart_left + index * bar_width + bar_width / 2
        value = as_int(item.get("anomalyFlowCount"))
        y = chart_top + chart_height - (value / max_count) * chart_height - 8
        parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="#991B1B"/>')
        parts.append(f'<text x="{x:.1f}" y="{y - 8:.1f}" text-anchor="middle" font-size="10" fill="#991B1B">{rank}</text>')
    parts.append(f'<text x="{chart_left}" y="{height - 28}" font-size="11" fill="#64748b">{html.escape(clean_text(rows[0].get("start"), "inicio"))}</text>')
    parts.append(f'<text x="{chart_left + chart_width}" y="{height - 28}" text-anchor="end" font-size="11" fill="#64748b">{html.escape(clean_text(rows[-1].get("end"), "fin"))}</text>')
    parts.append("</svg>")
    return "".join(parts)


def has_meaningful_phase_data(session) -> bool:
    return False


def collect_attack_timeline(session, top_n: int) -> tuple[list[dict], bool]:
    if has_meaningful_phase_data(session):
        query = """
        MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
        WHERE coalesce(r.gnnIsAnomaly, false) = true
          AND r.dominantAttackPhase IS NOT NULL
          AND trim(toString(r.dominantAttackPhase)) <> ''
        OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
        RETURN
          r.windowId AS windowId,
          coalesce(w.start, '') AS start,
          coalesce(w.end, '') AS end,
          r.dominantAttackPhase AS phase,
          count(r) AS anomalyCount,
          max(r.gnnAnomalyScore) AS maxScore,
          avg(r.gnnAnomalyScore) AS meanScore,
          collect(DISTINCT src.ip)[0..8] AS topSourceIps,
          collect(DISTINCT svc.id)[0..8] AS topServices,
          collect(DISTINCT r.dominantLabel)[0..8] AS topLabels
        ORDER BY start ASC, windowId ASC, phase ASC
        LIMIT $limit
        """
        return normalize_rows(run_query(session, query, limit=max(top_n, 50))), True

    query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.gnnIsAnomaly, false) = true
    OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
    RETURN
      r.windowId AS windowId,
      coalesce(w.start, '') AS start,
      coalesce(w.end, '') AS end,
      '' AS phase,
      count(r) AS anomalyCount,
      max(r.gnnAnomalyScore) AS maxScore,
      avg(r.gnnAnomalyScore) AS meanScore,
      collect(DISTINCT src.ip)[0..8] AS topSourceIps,
      collect(DISTINCT svc.id)[0..8] AS topServices,
      [] AS topLabels
    ORDER BY start ASC, windowId ASC
    LIMIT $limit
    """
    return normalize_rows(run_query(session, query, limit=max(top_n, 50))), False


def collect_top_windows(session, top_n: int) -> list[dict]:
    query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.gnnIsAnomaly, false) = true
    OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
    RETURN
      r.windowId AS windowId,
      coalesce(w.start, '') AS start,
      coalesce(w.end, '') AS end,
      count(r) AS anomalyCount,
      max(r.gnnAnomalyScore) AS maxScore,
      avg(r.gnnAnomalyScore) AS meanScore,
      count(DISTINCT src.ip) AS uniqueSources,
      count(DISTINCT svc.id) AS uniqueServices,
      [] AS phases,
      [] AS labels
    ORDER BY anomalyCount DESC, maxScore DESC, windowId ASC
    LIMIT $limit
    """
    return normalize_rows(run_query(session, query, limit=top_n))


def collect_top_values(session, property_name: str, alias: str, top_n: int) -> list[dict]:
    return []


def collect_visual_graphs(session, include_visual_graphs: bool) -> list[dict]:
    if not include_visual_graphs:
        return []
    query = """
    MATCH (g:VizGraph)
    RETURN
      g.id AS graphId,
      coalesce(g.title, g.id) AS title,
      coalesce(g.description, '') AS description,
      coalesce(g.nodeCount, 0) AS nodes,
      coalesce(g.relationshipCount, 0) AS relationships,
      g.mode AS mode,
      g.period AS period,
      g.activeModelType AS activeModelType,
      g.validation AS validation,
      coalesce(g.query, '') AS query
    ORDER BY graphId
    """
    return normalize_rows(run_query(session, query))


def fetch_viz_graph_detail(session, graph_id: str) -> tuple[list[dict], list[dict]]:
    nodes_query = """
    MATCH (n:VizNode)
    WHERE n.graphId = $graphId
    RETURN properties(n) AS node, labels(n) AS labels
    """
    rels_query = """
    MATCH (a:VizNode)-[r]->(b:VizNode)
    WHERE a.graphId = $graphId
      AND b.graphId = $graphId
    RETURN
      properties(a) AS source,
      labels(a) AS sourceLabels,
      type(r) AS relType,
      properties(r) AS relProps,
      properties(b) AS target,
      labels(b) AS targetLabels
    """
    nodes = run_query(session, nodes_query, graphId=graph_id)
    rels = run_query(session, rels_query, graphId=graph_id)
    return nodes, rels


def node_key(properties: dict) -> str:
    return clean_text(properties.get("id") or properties.get("label") or properties.get("graphId") or "node")


def node_label(properties: dict) -> str:
    return clean_text(properties.get("displayLabel") or properties.get("label") or properties.get("id") or "Nodo")


def node_type(labels: list[str]) -> str:
    ordered = [
        "VizInternalAttackerDevice",
        "VizInternalDevice",
        "VizInternalService",
        "VizScenarioAttackerDevice",
        "VizScenarioDevice",
        "VizScenarioService",
        "VizPhase",
        "VizIp",
        "VizService",
        "VizCase",
        "VizWindow",
        "VizNode",
    ]
    for label in ordered:
        if label in labels:
            return label
    return labels[0] if labels else "VizNode"


def node_color(labels: list[str]) -> str:
    if "VizInternalAttackerDevice" in labels:
        return "#ef4444"
    if "VizInternalDevice" in labels:
        return "#facc15"
    if "VizInternalService" in labels:
        return "#3b82f6"
    if "VizScenarioAttackerDevice" in labels:
        return "#E53935"
    if "VizScenarioDevice" in labels:
        return "#90A4AE"
    if "VizScenarioService" in labels:
        return "#90A4AE"
    if "VizZone" in labels:
        return "#a7f3d0"
    if "VizPhase" in labels:
        return "#ffb3a7"
    if "VizIp" in labels:
        return "#f6ad55"
    if "VizService" in labels:
        return "#f6e05e"
    if "VizCase" in labels:
        return "#c4b5fd"
    if "VizWindow" in labels:
        return "#d8b4fe"
    return "#bfdbfe" if "VizNode" in labels else "#e2e8f0"


def node_metric_lines(properties: dict, max_lines: int = 3) -> list[str]:
    candidates = []
    for key, label in [
        ("anomalyCount", "anom"),
        ("maxScore", "maxScore"),
        ("score", "score"),
        ("timeRange", "time"),
        ("windowId", "window"),
        ("windows", "windows"),
        ("phase", "phase"),
        ("role", "role"),
        ("serviceId", "svc"),
        ("port", "port"),
        ("proto", "proto"),
        ("totalBytesHuman", "bytes"),
        ("flows", "flows"),
    ]:
        value = properties.get(key)
        if value in (None, "", []):
            continue
        if isinstance(value, list):
            text = f"{label}: {len(value)}"
        else:
            text = f"{label}: {truncate_text(value, 28)}"
        candidates.append(text)
    return candidates[:max_lines]


def svg_text_block(x: float, y: float, lines: list[str], *, font_size: int, fill: str = "#102a43", anchor: str = "middle") -> str:
    rendered = []
    for index, line in enumerate(lines):
        rendered.append(
            f'<text x="{x:.1f}" y="{y + index * (font_size + 3):.1f}" text-anchor="{anchor}" '
            f'font-size="{font_size}" fill="{fill}">{html.escape(clean_text(line))}</text>'
        )
    return "".join(rendered)


def svg_node(node_id: str, properties: dict, labels: list[str], x: float, y: float) -> str:
    color = clean_text(properties.get("nodeColor"), "") or node_color(labels)
    title_lines = wrap_text(node_label(properties), max_chars=20, max_lines=3)
    metrics = node_metric_lines(properties, max_lines=3)
    radius = 58 if len(title_lines) + len(metrics) <= 4 else 66
    body = [
        f'<g id="{html.escape(safe_filename(node_id))}">',
        f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" fill="{color}" stroke="#334e68" stroke-width="1.5"/>',
        f'<text x="{x:.1f}" y="{y - radius + 16:.1f}" text-anchor="middle" font-size="10" fill="#52606d">{html.escape(node_type(labels))}</text>',
        svg_text_block(x, y - 18, title_lines, font_size=12, fill="#102a43"),
    ]
    if metrics:
        body.append(svg_text_block(x, y + 18, wrap_text(" | ".join(metrics), max_chars=26, max_lines=2), font_size=10, fill="#334e68"))
    body.append("</g>")
    return "".join(body)


def svg_header(title: str, description: str, graph_id: str, node_count: int, rel_count: int, truncated: bool) -> str:
    lines = [
        f'<text x="32" y="34" font-size="22" font-weight="700" fill="#102a43">{html.escape(truncate_text(title, 100))}</text>',
        f'<text x="32" y="58" font-size="13" fill="#52606d">{html.escape(truncate_text(description, 135))}</text>',
        f'<text x="32" y="80" font-size="12" fill="#65758b">graphId={html.escape(graph_id)} · nodos={node_count} · relaciones={rel_count} · vista visual resumida para explicación</text>',
    ]
    if truncated:
        lines.append('<text x="32" y="100" font-size="12" fill="#9f3412">Vista resumida: se muestran los nodos/relaciones principales.</text>')
    return "".join(lines)


def build_viz_node_map(node_rows: list[dict], rel_rows: list[dict]) -> dict[str, dict]:
    nodes = {}
    for row in node_rows:
        properties = row.get("node") or {}
        key = node_key(properties)
        nodes[key] = {"id": key, "properties": properties, "labels": row.get("labels") or []}
    for rel in rel_rows:
        for prop_key, label_key in [("source", "sourceLabels"), ("target", "targetLabels")]:
            properties = rel.get(prop_key) or {}
            key = node_key(properties)
            nodes.setdefault(key, {"id": key, "properties": properties, "labels": rel.get(label_key) or []})
    return nodes


def node_sort_key(node: dict):
    props = node["properties"]
    order_value = props.get("order")
    if order_value is not None:
        try:
            return (0, float(order_value), node_label(props))
        except (TypeError, ValueError):
            return (0, clean_text(order_value), node_label(props))
    return (1, node_label(props), node_key(props))


def build_timeline_positions(nodes: list[dict], width: int, y: int) -> dict[str, tuple[float, float]]:
    ordered = sorted(nodes, key=node_sort_key)
    if not ordered:
        return {}
    usable = width - 180
    gap = usable / max(len(ordered) - 1, 1)
    return {node["id"]: (90 + index * gap, y) for index, node in enumerate(ordered)}


def connected_components(node_ids: set[str], rels: list[dict]) -> list[list[str]]:
    adjacency = {node_id: set() for node_id in node_ids}
    for rel in rels:
        src = node_key(rel.get("source") or {})
        dst = node_key(rel.get("target") or {})
        if src in adjacency and dst in adjacency:
            adjacency[src].add(dst)
            adjacency[dst].add(src)
    seen = set()
    components = []
    for node_id in sorted(node_ids):
        if node_id in seen:
            continue
        stack = [node_id]
        seen.add(node_id)
        component = []
        while stack:
            current = stack.pop()
            component.append(current)
            for nxt in adjacency[current]:
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        components.append(component)
    return sorted(components, key=len, reverse=True)


def build_radial_positions(nodes: list[dict], rels: list[dict], width: int, height: int) -> dict[str, tuple[float, float]]:
    node_ids = {node["id"] for node in nodes}
    degree = {node_id: 0 for node_id in node_ids}
    for rel in rels:
        src = node_key(rel.get("source") or {})
        dst = node_key(rel.get("target") or {})
        if src in degree:
            degree[src] += 1
        if dst in degree:
            degree[dst] += 1
    components = connected_components(node_ids, rels) or [list(node_ids)]
    columns = min(2, max(1, len(components)))
    rows = math.ceil(len(components) / columns)
    cell_w = width / columns
    cell_h = max(240, (height - 130) / rows)
    positions = {}
    for index, component in enumerate(components):
        col = index % columns
        row = index // columns
        center_x = cell_w * col + cell_w / 2
        center_y = 140 + cell_h * row + cell_h / 2
        ranked = sorted(component, key=lambda item: (-degree.get(item, 0), item))
        center = ranked[0]
        positions[center] = (center_x, center_y)
        outer = ranked[1:]
        radius = min(cell_w, cell_h) * 0.35 if outer else 0
        for outer_index, node_id in enumerate(outer):
            angle = (2 * math.pi * outer_index) / max(len(outer), 1)
            positions[node_id] = (center_x + radius * math.cos(angle), center_y + radius * math.sin(angle))
    return positions


def select_viz_graph_subset(nodes: dict[str, dict], rels: list[dict], max_nodes: int = 30, max_rels: int = 40) -> tuple[list[dict], list[dict], bool]:
    degree = {node_id: 0 for node_id in nodes}
    for rel in rels:
        src = node_key(rel.get("source") or {})
        dst = node_key(rel.get("target") or {})
        if src in degree:
            degree[src] += 1
        if dst in degree:
            degree[dst] += 1
    ranked_nodes = sorted(nodes.values(), key=lambda node: (-degree.get(node["id"], 0), node_label(node["properties"])))
    selected_nodes = ranked_nodes[:max_nodes]
    selected_ids = {node["id"] for node in selected_nodes}
    selected_rels = [
        rel
        for rel in rels
        if node_key(rel.get("source") or {}) in selected_ids and node_key(rel.get("target") or {}) in selected_ids
    ][:max_rels]
    truncated = len(ranked_nodes) > max_nodes or len(rels) > max_rels
    return selected_nodes, selected_rels, truncated


def render_viz_graph_svg(graph: dict, node_rows: list[dict], rel_rows: list[dict]) -> str:
    graph_id = clean_text(graph.get("graphId"), "viz_graph")
    if graph_id.startswith("viz_internal_"):
        return render_internal_bipartite_svg(graph, node_rows, rel_rows)
    if graph_id.startswith("viz_scenario_"):
        return render_scenario_columns_svg(graph, node_rows, rel_rows)

    title = clean_text(graph.get("title"), graph_id)
    description = clean_text(graph.get("description"), "Grafo visual generado desde Neo4j.")
    nodes_map = build_viz_node_map(node_rows, rel_rows)
    all_rels = rel_rows
    is_timeline = "timeline" in graph_id.lower() or any(rel.get("relType") == "NEXT_PHASE" for rel in all_rels)
    nodes, rels, truncated = select_viz_graph_subset(nodes_map, all_rels, max_nodes=30, max_rels=40)

    if is_timeline:
        width = max(960, 180 + max(len(nodes), 1) * 150)
        height = 420
        positions = build_timeline_positions(nodes, width, y=235)
    else:
        width = 1100
        height = 760 if len(nodes) > 10 else 620
        positions = build_radial_positions(nodes, rels, width, height)

    rel_label_visible = len(rels) <= 15
    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#52606d"/></marker></defs>',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        svg_header(title, description, graph_id, len(nodes_map), len(all_rels), truncated),
    ]
    for rel in rels:
        src = node_key(rel.get("source") or {})
        dst = node_key(rel.get("target") or {})
        if src not in positions or dst not in positions:
            continue
        x1, y1 = positions[src]
        x2, y2 = positions[dst]
        svg_parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="#52606d" stroke-width="1.4" marker-end="url(#arrow)" opacity="0.75"/>'
        )
        if rel_label_visible:
            label = truncate_text(rel.get("relType"), 22)
            svg_parts.append(
                f'<text x="{((x1 + x2) / 2):.1f}" y="{((y1 + y2) / 2 - 6):.1f}" text-anchor="middle" font-size="10" fill="#334e68">{html.escape(label)}</text>'
            )
    for node in nodes:
        x, y = positions.get(node["id"], (width / 2, height / 2))
        svg_parts.append(svg_node(node["id"], node["properties"], node["labels"], x, y))
    svg_parts.append("</svg>")
    return "".join(svg_parts)


def internal_svg_title(graph: dict) -> str:
    graph_id = clean_text(graph.get("graphId"))
    titles = {
        "viz_internal_employees_before_attack": "Empleados internos - antes del ataque",
        "viz_internal_employees_during_attack": "Empleados internos - durante el ataque",
        "viz_internal_employees_full_dataset": "Empleados internos - dataset completo",
        "viz_internal_enterprise_before_attack": "Red interna completa - antes del ataque",
        "viz_internal_enterprise_during_attack": "Red interna completa - durante el ataque",
        "viz_internal_enterprise_full_dataset": "Red interna completa - dataset completo",
    }
    return titles.get(graph_id, clean_text(graph.get("title"), graph_id))


def edge_label(rel: dict) -> str:
    props = rel.get("relProps") or {}
    return clean_text(
        props.get("displayLabel")
        or props.get("label")
        or props.get("caption")
        or props.get("totalBytesHuman")
        or rel.get("relType"),
        "",
    )


def edge_width(rel: dict) -> float:
    props = rel.get("relProps") or {}
    total_bytes = max(as_float(props.get("totalBytes")), 1.0)
    width = 1.5 + min(5.0, math.log10(total_bytes + 1) * 0.8)
    if props.get("newDuringAttack") or as_int(props.get("anomalyCount")) > 0:
        width += 1.2
    return min(8.0, max(2.0, width))


def render_internal_bipartite_svg(graph: dict, node_rows: list[dict], rel_rows: list[dict]) -> str:
    graph_id = clean_text(graph.get("graphId"), "viz_internal")
    title = internal_svg_title(graph)
    description = clean_text(graph.get("description"), "Mapa interno agregado.")
    nodes_map = build_viz_node_map(node_rows, rel_rows)
    device_nodes = [
        node for node in nodes_map.values()
        if "VizInternalDevice" in node.get("labels", []) or "VizInternalAttackerDevice" in node.get("labels", [])
    ]
    service_nodes = [
        node for node in nodes_map.values()
        if "VizInternalService" in node.get("labels", [])
    ]

    rels = sorted(
        rel_rows,
        key=lambda rel: -as_float((rel.get("relProps") or {}).get("totalBytes")),
    )
    service_bytes = defaultdict(float)
    for rel in rels:
        service_bytes[node_key(rel.get("target") or {})] += as_float((rel.get("relProps") or {}).get("totalBytes"))
    device_nodes = sorted(device_nodes, key=lambda node: (clean_text((node.get("properties") or {}).get("role")), node_label(node.get("properties") or {})))
    service_nodes = sorted(service_nodes, key=lambda node: (-service_bytes.get(node["id"], 0), node_label(node.get("properties") or {})))

    row_count = max(len(device_nodes), len(service_nodes), 1)
    width = 980
    height = max(520, 170 + row_count * 86)
    device_x = 150
    service_x = 760
    top_y = 155
    usable_h = max(120, height - 230)
    device_gap = usable_h / max(len(device_nodes) - 1, 1)
    service_gap = usable_h / max(len(service_nodes) - 1, 1)
    positions = {}
    for index, node in enumerate(device_nodes):
        positions[node["id"]] = (device_x, top_y + index * device_gap)
    for index, node in enumerate(service_nodes):
        positions[node["id"]] = (service_x, top_y + index * service_gap)

    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<defs><marker id="arrow-internal" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#6b7280"/></marker></defs>',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="32" y="34" font-size="22" font-weight="700" fill="#102a43">{html.escape(truncate_text(title, 100))}</text>',
        f'<text x="32" y="58" font-size="13" fill="#52606d">{html.escape(truncate_text(description, 135))}</text>',
        f'<text x="32" y="80" font-size="12" fill="#65758b">graphId={html.escape(graph_id)} · devices={len(device_nodes)} · services={len(service_nodes)} · relaciones={len(rels)} · layout bipartito agregado</text>',
        '<rect x="32" y="96" width="18" height="18" rx="9" fill="#FFD84A" stroke="#9A7A00"/>',
        '<text x="58" y="110" font-size="12" fill="#334e68">Device interno</text>',
        '<rect x="180" y="96" width="18" height="18" rx="9" fill="#E53935" stroke="#8B0000"/>',
        '<text x="206" y="110" font-size="12" fill="#334e68">Device interno con actividad atacante</text>',
        '<rect x="450" y="96" width="18" height="18" rx="9" fill="#2196F3" stroke="#0D47A1"/>',
        '<text x="476" y="110" font-size="12" fill="#334e68">Service interno</text>',
    ]

    for rel in rels:
        src = node_key(rel.get("source") or {})
        dst = node_key(rel.get("target") or {})
        if src not in positions or dst not in positions:
            continue
        x1, y1 = positions[src]
        x2, y2 = positions[dst]
        props = rel.get("relProps") or {}
        stroke = "#d97706" if props.get("newDuringAttack") or as_int(props.get("anomalyCount")) > 0 else "#9ca3af"
        width_value = edge_width(rel)
        label = edge_label(rel)
        svg_parts.append(
            f'<line x1="{x1 + 58:.1f}" y1="{y1:.1f}" x2="{x2 - 70:.1f}" y2="{y2:.1f}" stroke="{stroke}" stroke-width="{width_value:.1f}" marker-end="url(#arrow-internal)" opacity="0.82"/>'
        )
        label_x = (x1 + x2) / 2
        label_y = (y1 + y2) / 2 - 8
        svg_parts.append(
            f'<rect x="{label_x - 44:.1f}" y="{label_y - 15:.1f}" width="88" height="20" rx="4" fill="#ffffff" stroke="#e5e7eb"/>'
            f'<text x="{label_x:.1f}" y="{label_y:.1f}" text-anchor="middle" font-size="11" font-weight="700" fill="#334e68">{html.escape(truncate_text(label, 16))}</text>'
        )

    def render_internal_node(node: dict):
        props = node.get("properties") or {}
        labels = node.get("labels") or []
        x, y = positions.get(node["id"], (width / 2, height / 2))
        is_service = "VizInternalService" in labels
        is_attacker = "VizInternalAttackerDevice" in labels
        fill = props.get("nodeColor") or ("#2196F3" if is_service else ("#E53935" if is_attacker else "#FFD84A"))
        stroke = "#0D47A1" if is_service else ("#8B0000" if is_attacker else "#9A7A00")
        text_fill = "#ffffff" if is_service or is_attacker else "#000000"
        radius = 54 if not is_service else 62
        svg = [
            f'<g id="{html.escape(safe_filename(node["id"]))}">',
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" fill="{fill}" stroke="{stroke}" stroke-width="2"/>',
        ]
        caption = clean_text(props.get("caption") or node_label(props))
        lines = wrap_text(caption, max_chars=24 if is_service else 18, max_lines=3)
        start_y = y - (len(lines) - 1) * 8
        for index, line in enumerate(lines):
            svg.append(
                f'<text x="{x:.1f}" y="{start_y + index * 16:.1f}" text-anchor="middle" font-size="12" font-weight="700" fill="{text_fill}">{html.escape(line)}</text>'
            )
        svg.append("</g>")
        return "".join(svg)

    for node in device_nodes:
        svg_parts.append(render_internal_node(node))
    for node in service_nodes:
        svg_parts.append(render_internal_node(node))
    svg_parts.append("</svg>")
    return "".join(svg_parts)


def scenario_zone_order(network: str) -> int:
    order = {"internet": 0, "firewall": 1, "dmz": 2, "intranet": 3}
    return order.get(clean_text(network, "unknown").lower(), 4)


def scenario_edge_width(rel: dict) -> float:
    props = rel.get("relProps") or {}
    total_bytes = max(as_float(props.get("totalBytes")), 0.0)
    flows = max(as_float(props.get("flows")), 1.0)
    basis = total_bytes if total_bytes > 0 else flows * 256
    width = 1.4 + min(5.2, math.log10(basis + 1) * 0.72)
    if as_int(props.get("attackerFlows")) > 0 or as_int(props.get("maliciousFlows")) > 0 or as_int(props.get("anomalyCount")) > 0:
        width += 1.3
    if props.get("newDuringAttack"):
        width += 0.8
    return min(8.5, max(2.0, width))


def scenario_edge_color(rel: dict) -> str:
    props = rel.get("relProps") or {}
    if as_int(props.get("attackerFlows")) > 0 or as_int(props.get("maliciousFlows")) > 0 or as_int(props.get("anomalyCount")) > 0:
        return "#E53935"
    if props.get("newDuringAttack"):
        return "#FB8C00"
    return "#B0B0B0"


def render_scenario_columns_svg(graph: dict, node_rows: list[dict], rel_rows: list[dict]) -> str:
    graph_id = clean_text(graph.get("graphId"), "viz_scenario")
    title = clean_text(graph.get("title"), graph_id)
    description = clean_text(graph.get("description"), "Mapa del escenario conocido.")
    nodes_map = build_viz_node_map(node_rows, rel_rows)
    nodes = sorted(
        nodes_map.values(),
        key=lambda node: (
            scenario_zone_order((node.get("properties") or {}).get("network")),
            0 if "VizScenarioAttackerDevice" in node.get("labels", []) else 1,
            clean_text((node.get("properties") or {}).get("role")),
            node_label(node.get("properties") or {}),
        ),
    )
    rels = sorted(
        rel_rows,
        key=lambda rel: (
            -as_int((rel.get("relProps") or {}).get("attackerFlows")),
            -as_int((rel.get("relProps") or {}).get("maliciousFlows")),
            -as_int((rel.get("relProps") or {}).get("anomalyCount")),
            -as_float((rel.get("relProps") or {}).get("totalBytes")),
            -as_int((rel.get("relProps") or {}).get("flows")),
        ),
    )
    zones = ["internet", "firewall", "dmz", "intranet"]
    zone_nodes = {zone: [] for zone in zones}
    zone_nodes["unknown"] = []
    for node in nodes:
        network = clean_text((node.get("properties") or {}).get("network"), "unknown").lower()
        zone_nodes.setdefault(network if network in zone_nodes else "unknown", []).append(node)

    max_rows = max([len(items) for items in zone_nodes.values()] + [1])
    width = 1160
    height = max(620, 180 + max_rows * 74)
    x_by_zone = {"internet": 140, "firewall": 380, "dmz": 620, "intranet": 900, "unknown": 1050}
    y_top = 170
    positions = {}
    for zone, items in zone_nodes.items():
        gap = max(62, min(88, (height - 240) / max(len(items) - 1, 1)))
        for index, node in enumerate(items):
            positions[node["id"]] = (x_by_zone.get(zone, 1050), y_top + index * gap)

    svg_parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<defs><marker id="arrow-scenario" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#6b7280"/></marker></defs>',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="32" y="34" font-size="22" font-weight="700" fill="#102a43">{html.escape(truncate_text(title, 100))}</text>',
        f'<text x="32" y="58" font-size="13" fill="#52606d">{html.escape(truncate_text(description, 135))}</text>',
        f'<text x="32" y="80" font-size="12" fill="#65758b">graphId={html.escape(graph_id)} · nodos={len(nodes)} · relaciones={len(rels)} · layout por zonas del escenario</text>',
    ]
    legend = [
        ("Attacker", "#E53935"),
        ("Internet conocido", "#90A4AE"),
        ("Firewall", "#FB8C00"),
        ("DMZ", "#AB47BC"),
        ("Intranet", "#FFD84A"),
        ("Edge anómala", "#E53935"),
        ("Edge nueva", "#FB8C00"),
    ]
    lx = 32
    for label, color in legend:
        svg_parts.append(f'<rect x="{lx}" y="98" width="18" height="18" rx="5" fill="{color}" stroke="#334e68"/>')
        svg_parts.append(f'<text x="{lx + 24}" y="112" font-size="12" fill="#334e68">{html.escape(label)}</text>')
        lx += max(92, len(label) * 8 + 42)
    for zone, x in x_by_zone.items():
        if zone == "unknown" and not zone_nodes.get(zone):
            continue
        svg_parts.append(f'<text x="{x}" y="145" text-anchor="middle" font-size="13" font-weight="700" fill="#334e68">{html.escape(zone.upper())}</text>')

    for rel in rels:
        src = node_key(rel.get("source") or {})
        dst = node_key(rel.get("target") or {})
        if src not in positions or dst not in positions:
            continue
        x1, y1 = positions[src]
        x2, y2 = positions[dst]
        stroke = scenario_edge_color(rel)
        label = edge_label(rel)
        width_value = scenario_edge_width(rel)
        svg_parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{stroke}" stroke-width="{width_value:.1f}" marker-end="url(#arrow-scenario)" opacity="0.75"/>'
        )
        if len(rels) <= 35 or scenario_edge_color(rel) != "#B0B0B0":
            label_x = (x1 + x2) / 2
            label_y = (y1 + y2) / 2 - 6
            svg_parts.append(
                f'<rect x="{label_x - 48:.1f}" y="{label_y - 15:.1f}" width="96" height="20" rx="4" fill="#ffffff" stroke="#e5e7eb" opacity="0.92"/>'
                f'<text x="{label_x:.1f}" y="{label_y:.1f}" text-anchor="middle" font-size="10" font-weight="700" fill="#334e68">{html.escape(truncate_text(label, 18))}</text>'
            )

    for node in nodes:
        props = node.get("properties") or {}
        labels = node.get("labels") or []
        x, y = positions.get(node["id"], (width / 2, height / 2))
        is_service = "VizScenarioService" in labels
        is_attacker = "VizScenarioAttackerDevice" in labels
        fill = clean_text(props.get("nodeColor") or props.get("color") or node_color(labels), "#90A4AE")
        stroke = "#0D47A1" if is_service else ("#8B0000" if is_attacker else "#334e68")
        text_fill = "#ffffff" if is_service or is_attacker or fill in {"#AB47BC", "#E53935", "#FB8C00"} else "#102a43"
        caption = clean_text(props.get("caption") or props.get("displayLabel") or node_label(props))
        lines = wrap_text(caption, max_chars=22 if is_service else 18, max_lines=3)
        if is_service:
            w = 150
            h = 62
            svg_parts.append(
                f'<rect x="{x - w/2:.1f}" y="{y - h/2:.1f}" width="{w}" height="{h}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            )
        else:
            radius = 48 if not is_attacker else 56
            svg_parts.append(
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            )
        start_y = y - (len(lines) - 1) * 8
        for index, line in enumerate(lines):
            svg_parts.append(
                f'<text x="{x:.1f}" y="{start_y + index * 16:.1f}" text-anchor="middle" font-size="11" font-weight="700" fill="{text_fill}">{html.escape(line)}</text>'
            )
    svg_parts.append("</svg>")
    return "".join(svg_parts)


def generate_viz_graph_svgs(session, data: dict) -> dict:
    visual_paths = []
    for graph in data.get("visualGraphs", []):
        graph_id = clean_text(graph.get("graphId"))
        if not graph_id:
            continue
        node_rows, rel_rows = fetch_viz_graph_detail(session, graph_id)
        if not node_rows and not rel_rows:
            graph.update({"svgPath": "", "relativeSvgPath": "", "svgExists": False})
            continue
        filename = visual_graph_svg_filename(graph_id)
        path = FIGURES_DIR / filename
        svg = render_viz_graph_svg(graph, node_rows, rel_rows)
        write_text(path, svg)
        graph.update(
            {
                "nodes": as_int(graph.get("nodes") or len(node_rows)),
                "relationships": as_int(graph.get("relationships") or len(rel_rows)),
                "svgPath": str(path),
                "relativeSvgPath": relative_figure_path(path),
                "svgExists": path.exists() and path.stat().st_size > 0,
            }
        )
        if graph["svgExists"]:
            visual_paths.append(str(path))
    return {
        "visualGraphFiguresGenerated": len(visual_paths),
        "visualGraphFigurePaths": visual_paths,
    }


def build_interactive_graph_payload(graph: dict, node_rows: list[dict], rel_rows: list[dict]) -> dict:
    graph_id = clean_text(graph.get("graphId"))
    if graph_id.startswith("viz_internal_"):
        return build_internal_interactive_graph_payload(graph, node_rows, rel_rows)
    if graph_id.startswith("viz_scenario_"):
        return build_scenario_interactive_graph_payload(graph, node_rows, rel_rows)

    nodes_map = build_viz_node_map(node_rows, rel_rows)
    nodes = []
    for node in sorted(nodes_map.values(), key=lambda item: node_label(item["properties"])):
        properties = node.get("properties") or {}
        labels = node.get("labels") or []
        nodes.append(
            {
                "id": node_key(properties),
                "label": node_label(properties),
                "type": node_type(labels),
                "labels": labels,
                "properties": properties,
            }
        )

    edges = []
    for index, rel in enumerate(rel_rows, start=1):
        src = node_key(rel.get("source") or {})
        dst = node_key(rel.get("target") or {})
        rel_type = clean_text(rel.get("relType"), "REL")
        edges.append(
            {
                "id": f"{safe_filename(src)}__{safe_filename(rel_type)}__{safe_filename(dst)}__{index}",
                "source": src,
                "target": dst,
                "label": rel_type,
                "type": rel_type,
                "properties": rel.get("relProps") or {},
            }
        )
    return {
        "graphId": graph.get("graphId"),
        "title": graph.get("title"),
        "description": graph.get("description"),
        "nodes": nodes,
        "edges": edges,
    }


def build_internal_interactive_graph_payload(graph: dict, node_rows: list[dict], rel_rows: list[dict]) -> dict:
    nodes_map = build_viz_node_map(node_rows, rel_rows)
    device_nodes = [
        node for node in nodes_map.values()
        if "VizInternalDevice" in node.get("labels", []) or "VizInternalAttackerDevice" in node.get("labels", [])
    ]
    service_nodes = [
        node for node in nodes_map.values()
        if "VizInternalService" in node.get("labels", [])
    ]
    service_bytes = defaultdict(float)
    for rel in rel_rows:
        service_bytes[node_key(rel.get("target") or {})] += as_float((rel.get("relProps") or {}).get("totalBytes"))
    device_nodes = sorted(device_nodes, key=lambda node: (clean_text((node.get("properties") or {}).get("role")), node_label(node.get("properties") or {})))
    service_nodes = sorted(service_nodes, key=lambda node: (-service_bytes.get(node["id"], 0), node_label(node.get("properties") or {})))

    top_y = 110
    row_count = max(len(device_nodes), len(service_nodes), 1)
    gap = max(72, min(105, 560 / max(row_count - 1, 1)))
    positions = {}
    for index, node in enumerate(device_nodes):
        positions[node["id"]] = {"x": 120, "y": top_y + index * gap}
    for index, node in enumerate(service_nodes):
        positions[node["id"]] = {"x": 650, "y": top_y + index * gap}

    nodes = []
    for node in device_nodes + service_nodes:
        properties = node.get("properties") or {}
        labels = node.get("labels") or []
        pos = positions.get(node["id"], {"x": 0, "y": 0})
        nodes.append(
            {
                "id": node_key(properties),
                "label": node_label(properties),
                "displayLabel": clean_text(properties.get("displayLabel") or node_label(properties)),
                "nodeKind": clean_text(properties.get("nodeKind")),
                "color": clean_text(properties.get("nodeColor") or properties.get("color") or node_color(labels)),
                "tooltip": clean_text(properties.get("tooltip") or properties.get("title") or node_label(properties)),
                "type": node_type(labels),
                "labels": labels,
                "x": pos["x"],
                "y": pos["y"],
                "fixed": True,
                "properties": properties,
            }
        )

    edges = []
    for index, rel in enumerate(rel_rows, start=1):
        src = node_key(rel.get("source") or {})
        dst = node_key(rel.get("target") or {})
        props = rel.get("relProps") or {}
        label = clean_text(props.get("displayLabel") or props.get("totalBytesHuman") or props.get("caption") or "")
        edges.append(
            {
                "id": f"{safe_filename(src)}__internal__{safe_filename(dst)}__{index}",
                "source": src,
                "target": dst,
                "label": label,
                "displayLabel": label,
                "tooltip": clean_text(props.get("tooltip") or props.get("title") or label),
                "width": edge_width(rel),
                "totalBytes": as_int(props.get("totalBytes")),
                "flows": as_int(props.get("flows")),
                "windows": as_int(props.get("windows")),
                "type": clean_text(rel.get("relType"), "VIZ_CONSUMES_INTERNAL"),
                "properties": props,
            }
        )
    return {
        "graphId": graph.get("graphId"),
        "title": graph.get("title"),
        "description": graph.get("description"),
        "layout": "bipartite_internal",
        "nodes": nodes,
        "edges": edges,
    }


def build_scenario_interactive_graph_payload(graph: dict, node_rows: list[dict], rel_rows: list[dict]) -> dict:
    nodes_map = build_viz_node_map(node_rows, rel_rows)
    nodes_by_zone = defaultdict(list)
    for node in nodes_map.values():
        props = node.get("properties") or {}
        network = clean_text(props.get("network"), "unknown").lower()
        nodes_by_zone[network].append(node)
    for zone in nodes_by_zone:
        nodes_by_zone[zone].sort(
            key=lambda node: (
                0 if "VizScenarioAttackerDevice" in node.get("labels", []) else 1,
                0 if "VizScenarioDevice" in node.get("labels", []) else 1,
                clean_text((node.get("properties") or {}).get("role")),
                node_label(node.get("properties") or {}),
            )
        )

    x_by_zone = {"internet": 120, "firewall": 340, "dmz": 560, "intranet": 800, "unknown": 1020}
    positions = {}
    for zone, items in nodes_by_zone.items():
        gap = max(68, min(96, 640 / max(len(items) - 1, 1)))
        for index, node in enumerate(items):
            positions[node["id"]] = {
                "x": x_by_zone.get(zone, x_by_zone["unknown"]),
                "y": 115 + index * gap,
            }

    nodes = []
    for node in sorted(nodes_map.values(), key=lambda item: (scenario_zone_order((item.get("properties") or {}).get("network")), node_label(item.get("properties") or {}))):
        properties = node.get("properties") or {}
        labels = node.get("labels") or []
        pos = positions.get(node["id"], {"x": 0, "y": 0})
        nodes.append(
            {
                "id": node_key(properties),
                "label": node_label(properties),
                "displayLabel": clean_text(properties.get("displayLabel") or node_label(properties)),
                "nodeKind": clean_text(properties.get("nodeKind")),
                "network": clean_text(properties.get("network"), "unknown"),
                "color": clean_text(properties.get("nodeColor") or properties.get("color") or node_color(labels)),
                "tooltip": clean_text(properties.get("tooltip") or properties.get("title") or node_label(properties)),
                "type": node_type(labels),
                "labels": labels,
                "x": pos["x"],
                "y": pos["y"],
                "fixed": True,
                "shape": "rect" if "VizScenarioService" in labels else "circle",
                "properties": properties,
            }
        )

    edges = []
    for index, rel in enumerate(rel_rows, start=1):
        src = node_key(rel.get("source") or {})
        dst = node_key(rel.get("target") or {})
        props = rel.get("relProps") or {}
        label = clean_text(props.get("displayLabel") or props.get("caption") or props.get("totalBytesHuman") or props.get("flows") or "")
        edges.append(
            {
                "id": f"{safe_filename(src)}__scenario__{safe_filename(dst)}__{index}",
                "source": src,
                "target": dst,
                "label": label,
                "displayLabel": label,
                "tooltip": clean_text(props.get("tooltip") or props.get("title") or label),
                "width": scenario_edge_width(rel),
                "color": scenario_edge_color(rel),
                "totalBytes": as_int(props.get("totalBytes")),
                "flows": as_int(props.get("flows")),
                "windows": as_int(props.get("windows")),
                "type": clean_text(rel.get("relType"), "VIZ_SCENARIO_COMMUNICATES"),
                "properties": props,
            }
        )
    return {
        "graphId": graph.get("graphId"),
        "title": graph.get("title"),
        "description": graph.get("description"),
        "layout": "scenario_columns",
        "nodes": nodes,
        "edges": edges,
    }


def build_interactive_html(graphs: list[dict], graph_paths: list[str], model_comparison: dict | None = None) -> str:
    embedded = json.dumps(graphs, ensure_ascii=False).replace("</", "<\\/")
    options = "".join(
        f'<option value="{html.escape(graph["graphId"])}">{html.escape(display(graph.get("title"), graph["graphId"]))}</option>'
        for graph in graphs
    )
    path_list = "".join(f"<li><code>{html.escape(path)}</code></li>" for path in graph_paths)
    model_comparison = model_comparison or {}
    model_rows = model_rows_from_comparison(model_comparison)
    if model_rows:
        model_items = "".join(
            "<tr>"
            f"<td><code>{html.escape(display(row.get('label')))}</code></td>"
            f"<td>{html.escape(str(row.get('precision', '')))}</td>"
            f"<td>{html.escape(str(row.get('recall', '')))}</td>"
            f"<td>{html.escape(str(row.get('f1', '')))}</td>"
            f"<td>{html.escape(str(row.get('anomalyRows', '')))}</td>"
            f"<td>{html.escape(str(row.get('usesPytorchGeometric', '')))}</td>"
            f"<td>{html.escape(str(row.get('usesMessagePassing', '')))}</td>"
            f"<td>{html.escape(str(row.get('usesEdgeAttrInMessagePassing', '')))}</td>"
            "</tr>"
            for row in model_rows
        )
        model_section = (
            "<h3>Comparativa de modelos</h3>"
            f"<p class=\"muted\">Modelo activo en Neo4j: <code>{html.escape(display(model_comparison.get('activeModelType'), 'unknown'))}</code>.</p>"
            "<p class=\"muted\"><code>edge_autoencoder_baseline_v1</code> es el baseline de aristas archivado. "
            "<code>pyg_gnn_v1</code> usa GraphSAGE message passing y <code>pyg_gnn_v2</code> usa edge_attr en message passing.</p>"
            "<table><thead><tr><th>Modelo</th><th>Precision</th><th>Recall</th><th>F1</th><th>Anomalias</th><th>PyG</th><th>Message passing</th><th>edge_attr MP</th></tr></thead>"
            f"<tbody>{model_items}</tbody></table>"
            f"<p class=\"muted\">{html.escape(model_comparison.get('interpretation', 'Comparativa experimental disponible en report.html.'))}</p>"
        )
    else:
        model_section = (
            "<h3>Comparativa de modelos</h3>"
            "<p class=\"muted\">Comparativa no disponible. Ejecute Workflow 04-06 con model_type=pyg_gnn_v1 y regenere el informe.</p>"
        )
    style = """
    body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: #17202a; background: #f8fafc; }
    header { padding: 18px 24px; background: #102a43; color: #f8fafc; }
    header h1 { margin: 0 0 6px; font-size: 1.4rem; }
    main { display: grid; grid-template-columns: minmax(0, 1fr) 340px; min-height: calc(100vh - 88px); }
    .toolbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; padding: 12px 16px; background: #fff; border-bottom: 1px solid #d9e2ec; }
    select, input, button { font: inherit; padding: 7px 9px; border: 1px solid #bcccdc; border-radius: 6px; background: #fff; }
    button { cursor: pointer; }
    #canvas-wrap { position: relative; overflow: hidden; background: #ffffff; }
    #graph-svg { width: 100%; height: calc(100vh - 145px); display: block; touch-action: none; cursor: grab; }
    #graph-svg:active { cursor: grabbing; }
    aside { border-left: 1px solid #d9e2ec; background: #ffffff; padding: 16px; overflow: auto; }
    .muted { color: #65758b; }
    .pill { display: inline-block; margin: 2px 4px 2px 0; padding: 2px 7px; border-radius: 999px; background: #edf2f7; font-size: .78rem; }
    pre { white-space: pre-wrap; word-break: break-word; background: #102a43; color: #f0f4f8; padding: 10px; border-radius: 6px; font-size: .78rem; }
    table { width: 100%; border-collapse: collapse; margin: 8px 0 14px; font-size: .82rem; }
    th, td { border-bottom: 1px solid #d9e2ec; padding: 6px 4px; text-align: left; vertical-align: top; }
    th { color: #334e68; font-weight: 700; }
    .node text { pointer-events: none; }
    .node circle { stroke: #334e68; stroke-width: 1.5; }
    .node.highlight circle { stroke: #d97706; stroke-width: 4; }
    .edge { stroke: #52606d; stroke-width: 1.5; opacity: .75; marker-end: url(#arrow); }
    .edge-hit { stroke: transparent; stroke-width: 14; cursor: pointer; }
    .edge.highlight { stroke: #d97706; stroke-width: 3; opacity: 1; }
    .hidden { display: none; }
    @media (max-width: 900px) { main { grid-template-columns: 1fr; } aside { border-left: 0; border-top: 1px solid #d9e2ec; } #graph-svg { height: 68vh; } }
    """
    script = """
    const graphs = JSON.parse(document.getElementById('graph-data').textContent);
    const graphById = new Map(graphs.map(g => [g.graphId, g]));
    const colors = {VizInternalAttackerDevice:'#E53935', VizInternalDevice:'#FFD84A', VizInternalService:'#2196F3', VizScenarioAttackerDevice:'#E53935', VizScenarioDevice:'#90A4AE', VizScenarioService:'#90A4AE', VizPhase:'#ffb3a7', VizIp:'#f6ad55', VizService:'#f6e05e', VizCase:'#c4b5fd', VizWindow:'#d8b4fe', VizZone:'#a7f3d0', VizNode:'#bfdbfe'};
    const svg = document.getElementById('graph-svg');
    const viewport = document.getElementById('viewport');
    const selector = document.getElementById('graph-selector');
    const search = document.getElementById('search');
    const details = document.getElementById('details');
    let currentGraph = null;
    let positions = new Map();
    let scale = 1, tx = 0, ty = 0;
    let draggingNode = null, draggingCanvas = null;

    function esc(v){ return String(v ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
    function radius(node){ if (String(node.nodeKind||'').startsWith('scenario_')) return node.nodeKind === 'scenario_service' ? 46 : (node.nodeKind === 'scenario_attacker_device' ? 56 : 48); if (node.layout === 'bipartite_internal' || String(node.nodeKind||'').startsWith('internal_')) return node.nodeKind === 'internal_service' ? 56 : 48; return Math.min(64, Math.max(34, 28 + Math.sqrt((node.edges || 1)) * 6)); }
    function nodeColor(node){ return node.color || (node.properties && node.properties.nodeColor) || colors[node.type] || '#e2e8f0'; }
    function nodeTextColor(node){ return ['internal_service','internal_attacker_device','scenario_service','scenario_attacker_device'].includes(node.nodeKind) ? '#ffffff' : '#102a43'; }
    function readableType(node){ if (node.nodeKind === 'internal_service' || node.nodeKind === 'scenario_service') return 'Service'; if (String(node.nodeKind||'').startsWith('internal_') || String(node.nodeKind||'').startsWith('scenario_')) return 'Device'; return node.type || 'Nodo'; }
    function setTransform(){ viewport.setAttribute('transform', `translate(${tx},${ty}) scale(${scale})`); }
    function layout(graph){
      const deg = new Map(graph.nodes.map(n => [n.id, 0]));
      graph.edges.forEach(e => { deg.set(e.source, (deg.get(e.source)||0)+1); deg.set(e.target, (deg.get(e.target)||0)+1); });
      graph.nodes.forEach(n => n.edges = deg.get(n.id) || 0);
      if (graph.layout === 'bipartite_internal' || graph.layout === 'scenario_columns' || graph.nodes.some(n => n.fixed)) {
        positions.clear();
        graph.nodes.forEach(n => positions.set(n.id, {x: Number(n.x || 0), y: Number(n.y || 0)}));
        scale = 1; tx = 190; ty = 25; setTransform();
        return;
      }
      const width = 1200, height = 760, cx = width/2, cy = height/2;
      const ranked = [...graph.nodes].sort((a,b) => (b.edges-a.edges) || a.label.localeCompare(b.label));
      positions.clear();
      if (!ranked.length) return;
      positions.set(ranked[0].id, {x: cx, y: cy});
      const rest = ranked.slice(1);
      const rings = Math.max(1, Math.ceil(rest.length / 12));
      rest.forEach((node, i) => {
        const ring = Math.floor(i / 12) + 1;
        const inRing = rest.filter((_, j) => Math.floor(j / 12) + 1 === ring).length;
        const idx = i % 12;
        const angle = (Math.PI * 2 * idx) / Math.max(inRing, 1);
        const r = 170 + (ring - 1) * 150;
        positions.set(node.id, {x: cx + Math.cos(angle)*r, y: cy + Math.sin(angle)*r});
      });
      scale = 1; tx = 0; ty = 0; setTransform();
    }
    function labelLines(text, max=18){
      const words = String(text || '').replace(/\\n/g,' ').split(/\\s+/).filter(Boolean);
      const lines = []; let line = '';
      for (const word of words) {
        const candidate = `${line} ${word}`.trim();
        if (candidate.length <= max) line = candidate;
        else { if (line) lines.push(line); line = word.slice(0, max); }
        if (lines.length >= 3) break;
      }
      if (line && lines.length < 3) lines.push(line);
      return lines.length ? lines : ['Nodo'];
    }
    function showDetails(kind, item){
      const props = item.properties || {};
      const labels = item.labels ? item.labels.map(l => `<span class="pill">${esc(l)}</span>`).join('') : '';
      details.innerHTML = `<h2>${esc(kind)}</h2><h3>${esc(item.label || item.type || item.id)}</h3>${labels}<pre>${esc(JSON.stringify(props, null, 2))}</pre>`;
    }
    function render(){
      const graph = currentGraph;
      viewport.innerHTML = '';
      const nodeIds = new Set(graph.nodes.map(n => n.id));
      graph.edges.filter(e => nodeIds.has(e.source) && nodeIds.has(e.target)).forEach(edge => {
        const a = positions.get(edge.source), b = positions.get(edge.target);
        if (!a || !b) return;
        const hit = document.createElementNS('http://www.w3.org/2000/svg','line');
        hit.setAttribute('x1', a.x); hit.setAttribute('y1', a.y); hit.setAttribute('x2', b.x); hit.setAttribute('y2', b.y);
        hit.setAttribute('class','edge-hit');
        hit.addEventListener('click', ev => { ev.stopPropagation(); document.querySelectorAll('.highlight').forEach(el => el.classList.remove('highlight')); line.classList.add('highlight'); showDetails('Relación', edge); });
        const line = document.createElementNS('http://www.w3.org/2000/svg','line');
        line.setAttribute('x1', a.x); line.setAttribute('y1', a.y); line.setAttribute('x2', b.x); line.setAttribute('y2', b.y);
        line.setAttribute('class','edge');
        line.setAttribute('stroke-width', edge.width || 1.5);
        if (edge.color) line.setAttribute('stroke', edge.color);
        viewport.appendChild(line); viewport.appendChild(hit);
        if (graph.layout === 'bipartite_internal' || graph.layout === 'scenario_columns' || graph.edges.length <= 18) {
          const t = document.createElementNS('http://www.w3.org/2000/svg','text');
          t.setAttribute('x',(a.x+b.x)/2); t.setAttribute('y',(a.y+b.y)/2 - 6); t.setAttribute('text-anchor','middle'); t.setAttribute('font-size','11'); t.setAttribute('font-weight','700'); t.setAttribute('fill','#334e68'); t.textContent = edge.displayLabel || edge.label || '';
          viewport.appendChild(t);
        }
      });
      graph.nodes.forEach(node => {
        const p = positions.get(node.id); if (!p) return;
        const g = document.createElementNS('http://www.w3.org/2000/svg','g');
        g.setAttribute('class','node'); g.dataset.label = `${node.displayLabel || node.label} ${node.id} ${JSON.stringify(node.properties || {})}`.toLowerCase();
        const shape = node.shape === 'rect' || node.nodeKind === 'scenario_service';
        const c = document.createElementNS('http://www.w3.org/2000/svg', shape ? 'rect' : 'circle');
        if (shape) {
          c.setAttribute('x', p.x - 72); c.setAttribute('y', p.y - 32); c.setAttribute('width', 144); c.setAttribute('height', 64); c.setAttribute('rx', 12);
        } else {
          c.setAttribute('cx', p.x); c.setAttribute('cy', p.y); c.setAttribute('r', radius(node));
        }
        c.setAttribute('fill', nodeColor(node));
        g.appendChild(c);
        const type = document.createElementNS('http://www.w3.org/2000/svg','text');
        type.setAttribute('x', p.x); type.setAttribute('y', p.y - radius(node) + 16); type.setAttribute('text-anchor','middle'); type.setAttribute('font-size','10'); type.setAttribute('fill', nodeTextColor(node)); type.textContent = readableType(node);
        g.appendChild(type);
        labelLines(node.displayLabel || node.label, (graph.layout === 'bipartite_internal' || graph.layout === 'scenario_columns') ? 23 : 18).forEach((line, i) => {
          const t = document.createElementNS('http://www.w3.org/2000/svg','text');
          t.setAttribute('x', p.x); t.setAttribute('y', p.y - 12 + i*15); t.setAttribute('text-anchor','middle'); t.setAttribute('font-size','12'); t.setAttribute('font-weight','700'); t.setAttribute('fill', nodeTextColor(node)); t.textContent = line;
          g.appendChild(t);
        });
        g.addEventListener('pointerdown', ev => { ev.stopPropagation(); draggingNode = {node, startX: ev.clientX, startY: ev.clientY}; g.setPointerCapture(ev.pointerId); });
        g.addEventListener('click', ev => { ev.stopPropagation(); document.querySelectorAll('.highlight').forEach(el => el.classList.remove('highlight')); g.classList.add('highlight'); showDetails('Nodo', node); });
        viewport.appendChild(g);
      });
      applySearch();
    }
    function loadGraph(id){
      currentGraph = graphById.get(id) || graphs[0];
      document.getElementById('graph-title').textContent = currentGraph.title || currentGraph.graphId;
      document.getElementById('graph-description').textContent = currentGraph.description || '';
      layout(currentGraph); render(); showDetails('Grafo', {label: currentGraph.title, properties: {graphId: currentGraph.graphId, nodes: currentGraph.nodes.length, edges: currentGraph.edges.length}});
    }
    function applySearch(){
      const q = search.value.trim().toLowerCase();
      document.querySelectorAll('.node').forEach(n => n.classList.toggle('hidden', q && !n.dataset.label.includes(q)));
    }
    selector.addEventListener('change', () => loadGraph(selector.value));
    search.addEventListener('input', applySearch);
    document.getElementById('reset').addEventListener('click', () => loadGraph(currentGraph.graphId));
    svg.addEventListener('wheel', ev => { ev.preventDefault(); const factor = ev.deltaY < 0 ? 1.1 : 0.9; scale = Math.min(4, Math.max(.25, scale * factor)); setTransform(); });
    svg.addEventListener('pointerdown', ev => { if (ev.target === svg) draggingCanvas = {x: ev.clientX, y: ev.clientY}; });
    svg.addEventListener('pointermove', ev => {
      if (draggingNode) {
        const p = positions.get(draggingNode.node.id); p.x += (ev.clientX - draggingNode.startX)/scale; p.y += (ev.clientY - draggingNode.startY)/scale; draggingNode.startX = ev.clientX; draggingNode.startY = ev.clientY; render();
      } else if (draggingCanvas) {
        tx += ev.clientX - draggingCanvas.x; ty += ev.clientY - draggingCanvas.y; draggingCanvas = {x: ev.clientX, y: ev.clientY}; setTransform();
      }
    });
    svg.addEventListener('pointerup', () => { draggingNode = null; draggingCanvas = null; });
    svg.addEventListener('pointerleave', () => { draggingNode = null; draggingCanvas = null; });
    if (graphs.length) loadGraph(graphs[0].graphId);
    """
    return f"""<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Informe interactivo de grafos visuales</title>
  <style>{style}</style>
</head>
<body>
  <header>
    <h1>Informe interactivo de grafos visuales</h1>
    <p>Visor offline de la capa Viz*. Permite zoom/pan, mover nodos, buscar entidades y revisar propiedades. Es una vista explicativa de actividad anomala observada, no una reconstruccion causal exacta.</p>
  </header>
  <main>
    <section>
      <div class="toolbar">
        <label>Grafo <select id="graph-selector">{options}</select></label>
        <label>Buscar <input id="search" placeholder="label, IP, serviceId..."></label>
        <button id="reset" type="button">Reset layout</button>
        <span class="muted">Datos exportados en <code>interactive_graphs/*.json</code></span>
      </div>
      <div id="canvas-wrap">
        <svg id="graph-svg" viewBox="0 0 1200 760" aria-label="Visor SVG interactivo con zoom, pan y propiedades">
          <defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#52606d"/></marker></defs>
          <g id="viewport"></g>
        </svg>
      </div>
    </section>
    <aside>
      <h2 id="graph-title">VizGraph</h2>
      <p id="graph-description" class="muted"></p>
      <h3>Metodologia</h3>
      <p class="muted">Los nodos Viz* son una capa de presentacion generada por el Workflow 08. No modifican Device, Service, TimeWindow ni OBSERVED_IN_WINDOW, y no se usan como features del modelo.</p>
      {model_section}
      <h3>JSON generados</h3>
      <ul>{path_list}</ul>
      <div id="details"><p class="muted">Seleccione un nodo o relacion para ver propiedades.</p></div>
    </aside>
  </main>
  <script id="graph-data" type="application/json">{embedded}</script>
  <script>{script}</script>
</body>
</html>
"""


def generate_interactive_graphs(session, data: dict) -> dict:
    INTERACTIVE_GRAPHS_DIR.mkdir(parents=True, exist_ok=True)
    graphs = []
    graph_paths = []
    for graph in data.get("visualGraphs", []):
        graph_id = clean_text(graph.get("graphId"))
        if not graph_id:
            continue
        node_rows, rel_rows = fetch_viz_graph_detail(session, graph_id)
        if not node_rows and not rel_rows:
            continue
        payload = build_interactive_graph_payload(graph, node_rows, rel_rows)
        filename = safe_filename(graph_id)
        if filename.startswith("viz_scenario_"):
            filename = filename.removeprefix("viz_")
        path = INTERACTIVE_GRAPHS_DIR / f"{filename}.json"
        write_json(path, payload)
        rel_path = path.relative_to(OUTPUT_DIR).as_posix()
        graph["interactiveJsonPath"] = str(path)
        graph["relativeInteractiveJsonPath"] = rel_path
        graph["interactiveJsonExists"] = path.exists() and path.stat().st_size > 0
        graphs.append(payload)
        graph_paths.append(str(path))

    if graphs:
        write_text(REPORT_INTERACTIVE_HTML, build_interactive_html(graphs, graph_paths, data.get("modelComparison")))
    elif REPORT_INTERACTIVE_HTML.exists():
        write_text(REPORT_INTERACTIVE_HTML, build_interactive_html([], [], data.get("modelComparison")))

    summary = {
        "reportInteractiveHtml": str(REPORT_INTERACTIVE_HTML),
        "interactiveGraphsGenerated": len(graph_paths),
        "internalCommunicationInteractiveGraphsGenerated": sum(
            1 for graph in data.get("visualGraphs", [])
            if clean_text(graph.get("graphId")).startswith("viz_internal_")
            and graph.get("interactiveJsonExists")
        ),
        "scenarioCommunicationInteractiveGraphsGenerated": sum(
            1 for graph in data.get("visualGraphs", [])
            if clean_text(graph.get("graphId")).startswith("viz_scenario_")
            and graph.get("interactiveJsonExists")
        ),
        "interactiveGraphPaths": graph_paths,
        "interactiveReportGenerated": REPORT_INTERACTIVE_HTML.exists() and REPORT_INTERACTIVE_HTML.stat().st_size > 0,
    }
    data["interactiveSummary"] = summary
    return summary


def collect_anomaly_cases(session, top_n: int, fallback_anomalies: list[dict]) -> tuple[list[dict], bool]:
    query = """
    MATCH (c:AnomalyCase)
    RETURN
      c.id AS caseId,
      coalesce(c.title, c.id) AS title,
      coalesce(c.severity, '') AS severity,
      coalesce(c.srcIp, '') AS srcIp,
      coalesce(c.serviceId, '') AS serviceId,
      coalesce(c.windowId, '') AS windowId,
      coalesce(c.phase, '') AS phase,
      coalesce(c.label, '') AS label,
      c.anomalyScore AS anomalyScore,
      coalesce(c.explanation, '') AS explanation
    ORDER BY anomalyScore DESC, caseId ASC
    LIMIT $limit
    """
    rows = normalize_rows(run_query(session, query, limit=top_n))
    if rows:
        return rows, True

    fallback = []
    for item in fallback_anomalies[:top_n]:
        fallback.append(
            {
                "caseId": "",
                "title": f"Anomalia observada {display(item.get('srcIp'))} -> {display(item.get('serviceId'))}",
                "severity": "",
                "srcIp": item.get("srcIp", ""),
                "serviceId": item.get("serviceId", ""),
                "windowId": item.get("windowId", ""),
                "phase": item.get("phase", ""),
                "label": item.get("label", ""),
                "anomalyScore": item.get("score"),
                "explanation": "Caso derivado directamente de una relacion OBSERVED_IN_WINDOW anomala.",
            }
        )
    return fallback, False


def normalize_rows(rows: list[dict]) -> list[dict]:
    normalized = []
    for row in rows:
        current = {}
        for key, value in row.items():
            if isinstance(value, float):
                current[key] = rounded(value, 6)
            elif isinstance(value, list):
                current[key] = normalize_list(value)
            else:
                current[key] = value
        normalized.append(current)
    return normalized


def read_json_file(path: Path):
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def collect_model_comparison() -> dict:
    baseline = read_json_file(BASELINE_MANIFEST)
    pyg_v1 = read_json_file(PYG_INFERENCE_SUMMARY)
    pyg_v2 = read_json_file(PYG_V2_INFERENCE_SUMMARY)

    baseline_metrics = None
    if baseline:
        baseline_metrics = {
            "modelType": "edge_autoencoder_baseline_v1",
            "isRealGnn": False,
            "usesPytorchGeometric": False,
            "usesMessagePassing": False,
            "usesEdgeAttrInMessagePassing": False,
            "precision": baseline.get("precision"),
            "recall": baseline.get("recall"),
            "f1": baseline.get("f1"),
            "prAuc": baseline.get("prAuc"),
            "anomalyRate": baseline.get("anomalyRate"),
            "anomalyRows": baseline.get("anomalyRows"),
            "rowsScored": baseline.get("rowsScored"),
            "threshold": baseline.get("threshold"),
            "note": baseline.get("note", "Baseline neuronal de aristas. No es una GNN real."),
        }

    def metrics_from_summary(summary: dict | None, default_model_type: str) -> dict | None:
        if not summary:
            return None
        evaluation = summary.get("metrics", {}).get("evaluation", {})
        return {
            "modelType": summary.get("modelType", default_model_type),
            "isRealGnn": True,
            "usesPytorchGeometric": bool(summary.get("usesPytorchGeometric")),
            "usesMessagePassing": bool(summary.get("usesMessagePassing")),
            "usesEdgeIndex": bool(summary.get("usesEdgeIndex")),
            "usesEdgeAttrInMessagePassing": bool(summary.get("usesEdgeAttrInMessagePassing")),
            "usesCleanTrainMessageGraph": bool(summary.get("usesCleanTrainMessageGraph")),
            "precision": summary.get("precision", evaluation.get("precision")),
            "recall": summary.get("recall", evaluation.get("recall")),
            "f1": summary.get("f1", evaluation.get("f1")),
            "prAuc": summary.get("prAuc", evaluation.get("prAuc")),
            "anomalyRate": summary.get("anomalyRate"),
            "anomalyRows": summary.get("anomalyRows"),
            "rowsScored": summary.get("rowsScored", summary.get("totalRows")),
            "threshold": summary.get("threshold"),
            "thresholdPercentile": summary.get("thresholdPercentile"),
            "validation": summary.get("validation"),
        }

    pyg_v1_metrics = metrics_from_summary(pyg_v1, "pyg_gnn_v1")
    pyg_v2_metrics = metrics_from_summary(pyg_v2, "pyg_gnn_v2")
    rows = [row for row in [baseline_metrics, pyg_v1_metrics, pyg_v2_metrics] if row]

    def best_by(metric: str):
        candidates = [row for row in rows if row.get(metric) is not None]
        if not candidates:
            return None
        return max(candidates, key=lambda row: as_float(row.get(metric))).get("modelType")

    best_f1 = best_by("f1")
    best_recall = best_by("recall")
    best_precision = best_by("precision")

    interpretation = "Comparativa no disponible: faltan summaries de modelos."
    if baseline_metrics and pyg_v1_metrics and pyg_v2_metrics:
        v1_f1 = as_float(pyg_v1_metrics.get("f1"))
        v2_f1 = as_float(pyg_v2_metrics.get("f1"))
        base_f1 = as_float(baseline_metrics.get("f1"))
        if v2_f1 > v1_f1 and v2_f1 < base_f1:
            interpretation = (
                "pyg_gnn_v2 mejora a pyg_gnn_v1 en F1/recall/PR-AUC al usar edge_attr en message passing, "
                "pero no supera al baseline de aristas en F1. Es una mejora metodológica y parcial de rendimiento."
            )
        elif v2_f1 > base_f1:
            interpretation = (
                "pyg_gnn_v2 supera al baseline por F1 en esta ejecución. Debe revisarse junto con precision, recall, "
                "threshold activo y barrido de thresholds."
            )
        else:
            interpretation = (
                "pyg_gnn_v2 no mejora el F1 del baseline. El resultado se documenta como experimento honesto; "
                "la arquitectura sí usa edge_attr y message passing real."
            )

    return {
        "available": bool(rows),
        "baselineMetrics": baseline_metrics,
        "pygGnnMetrics": pyg_v2_metrics or pyg_v1_metrics,
        "pygGnnV1Metrics": pyg_v1_metrics,
        "pygGnnV2Metrics": pyg_v2_metrics,
        "activeModelType": "pyg_gnn_v2" if pyg_v2_metrics else ("pyg_gnn_v1" if pyg_v1_metrics else "edge_autoencoder_baseline_v1"),
        "bestModelByF1": best_f1,
        "bestModelByRecall": best_recall,
        "bestModelByPrecision": best_precision,
        "usesPytorchGeometric": bool((pyg_v2_metrics or pyg_v1_metrics or {}).get("usesPytorchGeometric")),
        "usesMessagePassing": bool((pyg_v2_metrics or pyg_v1_metrics or {}).get("usesMessagePassing")),
        "usesEdgeAttrInMessagePassing": bool((pyg_v2_metrics or {}).get("usesEdgeAttrInMessagePassing")),
        "interpretation": interpretation,
    }


def model_rows_from_comparison(model_comparison: dict) -> list[dict]:
    rows = []
    for key, label in [
        ("baselineMetrics", "edge_autoencoder_baseline_v1"),
        ("pygGnnV1Metrics", "pyg_gnn_v1"),
        ("pygGnnV2Metrics", "pyg_gnn_v2"),
    ]:
        metrics = model_comparison.get(key)
        if metrics:
            row = dict(metrics)
            row["label"] = label
            rows.append(row)
    return rows


def collect_internal_communication_summary() -> dict:
    summary = read_json_file(INTERNAL_MAPS_SUMMARY_JSON) or {}
    maps = summary.get("maps") or []
    if not maps:
        return {
            "available": False,
            "summaryJson": str(INTERNAL_MAPS_SUMMARY_JSON),
            "internalCommunicationMapsGenerated": 0,
            "internalCommunicationMapFiguresGenerated": 0,
            "internalCommunicationInteractiveGraphsGenerated": 0,
            "internalEmployeeDeviceCount": 0,
            "internalAttackerDeviceCount": 0,
            "noExternalDevicesInInternalMaps": None,
            "noExternalServicesInInternalMaps": None,
            "activeModelType": summary.get("activeModelType"),
            "maps": [],
        }
    return {
        "available": True,
        "summaryJson": str(INTERNAL_MAPS_SUMMARY_JSON),
        "internalCommunicationMapsGenerated": as_int(summary.get("internalCommunicationMapsGenerated")),
        "internalEmployeeDeviceCount": as_int(summary.get("internalEmployeeDeviceCount")),
        "internalAttackerDeviceCount": as_int(summary.get("internalAttackerDeviceCount")),
        "noExternalDevicesInInternalMaps": summary.get("noExternalDevicesInInternalMaps"),
        "noExternalServicesInInternalMaps": summary.get("noExternalServicesInInternalMaps"),
        "onlyDeviceToServiceRelationships": summary.get("onlyDeviceToServiceRelationships"),
        "activeModelType": summary.get("activeModelType"),
        "warning": summary.get("warning", ""),
        "maps": maps,
    }


def collect_scenario_communication_summary() -> dict:
    summary = read_json_file(SCENARIO_MAPS_SUMMARY_JSON) or {}
    maps = summary.get("maps") or []
    if not maps:
        return {
            "available": False,
            "summaryJson": str(SCENARIO_MAPS_SUMMARY_JSON),
            "scenarioCommunicationMapsGenerated": 0,
            "knownScenarioIpsCount": summary.get("knownScenarioIpsCount", 0),
            "attackerIp": summary.get("attackerIp", "192.168.130.77"),
            "attackerIncludedInScenarioMaps": False,
            "scenarioMapsOnlyKnownScenarioIps": None,
            "scenarioMapsNoMassExternalIps": None,
            "scenarioMapsDeviceToServiceOnly": None,
            "maps": [],
            "attackerTopRelationships": [],
        }
    return {
        "available": True,
        "summaryJson": str(SCENARIO_MAPS_SUMMARY_JSON),
        "scenarioCommunicationMapsGenerated": as_int(summary.get("scenarioCommunicationMapsGenerated")),
        "knownScenarioIpsCount": as_int(summary.get("knownScenarioIpsCount")),
        "attackerIp": summary.get("attackerIp", "192.168.130.77"),
        "attackerIncludedInScenarioMaps": summary.get("attackerIncludedInScenarioMaps"),
        "scenarioMapsOnlyKnownScenarioIps": summary.get("scenarioMapsOnlyKnownScenarioIps"),
        "scenarioMapsNoMassExternalIps": summary.get("scenarioMapsNoMassExternalIps"),
        "scenarioMapsDeviceToServiceOnly": summary.get("scenarioMapsDeviceToServiceOnly"),
        "activeModelType": summary.get("activeModelType"),
        "networksIncluded": summary.get("networksIncluded", []),
        "attackerTopRelationships": summary.get("attackerTopRelationships", []),
        "maps": maps,
    }


def build_report_data(
    session,
    top_n: int,
    include_visual_graphs: bool,
    include_internal_communication_maps: bool = True,
    include_scenario_communication_maps: bool = True,
) -> dict:
    generated_at = now_iso()
    global_summary = collect_global_summary(session)
    topology = collect_topology(session, top_n)
    top_anomalies = collect_top_anomalies(session, top_n)
    suspicious_ips = collect_suspicious_ips(session, top_n)
    affected_services = collect_affected_services(session, top_n)
    attack_timeline, has_phases = collect_attack_timeline(session, top_n)
    top_windows = collect_top_windows(session, top_n)
    top_phases = collect_top_values(session, "dominantAttackPhase", "phase", top_n)
    top_labels = collect_top_values(session, "dominantLabel", "label", top_n)
    visual_graphs = collect_visual_graphs(session, include_visual_graphs)
    if not include_internal_communication_maps:
        visual_graphs = [
            graph for graph in visual_graphs
            if not clean_text(graph.get("graphId")).startswith("viz_internal_")
        ]
    if not include_scenario_communication_maps:
        visual_graphs = [
            graph for graph in visual_graphs
            if not clean_text(graph.get("graphId")).startswith("viz_scenario_")
        ]
    anomaly_cases, anomaly_cases_available = collect_anomaly_cases(session, top_n, top_anomalies)
    model_comparison = collect_model_comparison()
    internal_communication_maps = (
        collect_internal_communication_summary()
        if include_internal_communication_maps
        else {"available": False, "maps": [], "internalCommunicationMapsGenerated": 0}
    )
    scenario_communication_maps = (
        collect_scenario_communication_summary()
        if include_scenario_communication_maps
        else {"available": False, "maps": [], "scenarioCommunicationMapsGenerated": 0}
    )
    confirmed_communications = collect_confirmed_communication_report(session, top_n=max(top_n, 25))

    anomaly_summary = {
        "scoredRelationships": global_summary["scoredRelationships"],
        "anomalyRelationships": global_summary["anomalyRelationships"],
        "anomalyRate": global_summary["anomalyRate"],
        "anomalyWindows": global_summary["anomalyWindows"],
        "maxAnomalyScore": global_summary["maxAnomalyScore"],
        "meanAnomalyScore": global_summary["meanAnomalyScore"],
        "anomalyThreshold": global_summary["anomalyThreshold"],
        "topPhases": top_phases,
        "topLabels": top_labels,
        "hasPhaseData": has_phases,
    }
    network_scope = {
        "observedIps": global_summary["observedIps"],
        "enterpriseAssets": global_summary["enterpriseAssets"],
        "protectedEnterpriseAssets": global_summary["protectedEnterpriseAssets"],
        "knownScenarioAssets": global_summary["knownScenarioAssets"],
        "externalEndpoints": global_summary["externalEndpoints"],
        "externalObservedEndpoints": global_summary["externalObservedEndpoints"],
        "specialEndpoints": global_summary["specialEndpoints"],
        "unknownObservedEndpoints": global_summary["unknownObservedEndpoints"],
        "privateObserved": global_summary["privateObserved"],
        "unknownObserved": global_summary["unknownObserved"],
    }
    service_scope = {
        "observedServiceEndpoints": global_summary["observedServiceEndpoints"],
        "enterpriseServices": global_summary["enterpriseServices"],
        "enterpriseServiceEndpointsObserved": global_summary["enterpriseServiceEndpointsObserved"],
        "candidateEnterpriseServices": global_summary["candidateEnterpriseServices"],
        "scannedPortEndpoints": global_summary["scannedPortEndpoints"],
        "externalServiceEndpoints": global_summary["externalServiceEndpoints"],
        "externalServices": global_summary["externalServices"],
        "specialServiceEndpoints": global_summary["specialServiceEndpoints"],
        "specialServices": global_summary["specialServices"],
        "unknownServiceEndpoints": global_summary["unknownServiceEndpoints"],
        "unknownServices": global_summary["unknownServices"],
    }

    return {
        "generatedAt": generated_at,
        "globalSummary": global_summary,
        "networkScope": network_scope,
        "serviceScope": service_scope,
        "topology": topology,
        "anomalySummary": anomaly_summary,
        "topAnomalies": top_anomalies,
        "suspiciousIps": suspicious_ips,
        "affectedServices": affected_services,
        "attackTimeline": attack_timeline,
        "topWindows": top_windows,
        "anomalyCases": anomaly_cases,
        "anomalyCasesAvailable": anomaly_cases_available,
        "visualGraphs": visual_graphs,
        "internalCommunicationMaps": internal_communication_maps,
        "scenarioCommunicationMaps": scenario_communication_maps,
        "confirmedCommunicationsReport": confirmed_communications,
        "modelComparison": model_comparison,
        "visualQueries": [
            {"graphId": graph.get("graphId"), "query": graph.get("query", "")}
            for graph in visual_graphs
            if graph.get("query")
        ],
    }


def write_json(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def write_text(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def write_csv(path: Path, rows: list[dict], columns: list[str]):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({column: csv_value(row.get(column)) for column in columns})


def csv_value(value):
    if isinstance(value, list):
        return "; ".join(str(item) for item in value)
    if value is None:
        return ""
    return value


def markdown_table(rows: list[dict], columns: list[tuple[str, str]], empty_text: str = "No disponible.") -> str:
    if not rows:
        return empty_text
    headers = [label for _, label in columns]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        values = []
        for key, _ in columns:
            value = display(row.get(key), "")
            values.append(value.replace("|", "\\|").replace("\n", " "))
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines)


def html_table(rows: list[dict], columns: list[tuple[str, str]]) -> str:
    if not rows:
        return "<p class=\"muted\">No disponible en este dataset.</p>"
    header = "".join(f"<th>{html.escape(label)}</th>" for _, label in columns)
    body_rows = []
    for row in rows:
        cells = []
        for key, _ in columns:
            cells.append(f"<td>{html.escape(display(row.get(key), ''))}</td>")
        body_rows.append("<tr>" + "".join(cells) + "</tr>")
    return f"<table><thead><tr>{header}</tr></thead><tbody>{''.join(body_rows)}</tbody></table>"


def build_conclusions(data: dict) -> list[str]:
    global_summary = data["globalSummary"]
    anomaly_summary = data["anomalySummary"]
    suspicious_ips = data["suspiciousIps"]
    affected_services = data["affectedServices"]
    conclusions = []

    if anomaly_summary["anomalyRelationships"] > 0:
        conclusions.append(
            "Se observa actividad anómala en una parte del grafo scoreado. "
            "La concentración debe interpretarse como priorización para revisión, no como causalidad fuerte."
        )
    else:
        conclusions.append("No se han detectado relaciones anómalas con el umbral actual.")

    if suspicious_ips:
        top_ip = suspicious_ips[0]
        conclusions.append(
            "La IP sospechosa priorizada por score y volumen de anomalías es "
            f"{display(top_ip.get('ip'))}, con {display(top_ip.get('anomalyCount'), '0')} relaciones anómalas."
        )
    else:
        conclusions.append("No hay IPs sospechosas destacadas en los resultados disponibles.")

    if affected_services:
        top_service = affected_services[0]
        conclusions.append(
            "El servicio con mayor concentración de anomalías es "
            f"{display(top_service.get('serviceId'))}, con {display(top_service.get('anomalyCount'), '0')} relaciones anómalas."
        )
    else:
        conclusions.append("No hay servicios afectados destacados en los resultados disponibles.")

    if anomaly_summary.get("topPhases"):
        phase_names = [display(item.get("phase")) for item in anomaly_summary["topPhases"][:3]]
        conclusions.append(
            "Existen fases o categorías temporales asociadas a anomalías. Las principales son: "
            + ", ".join(phase_names)
            + ". Se usan solo como metadatos explicativos."
        )
    else:
        conclusions.append(
            "No hay fases de ataque disponibles o no están pobladas; el análisis temporal se basa en ventanas y scores."
        )

    if global_summary["scoredRelationships"] == 0:
        conclusions.append(
            "No hay relaciones con score GNN. Conviene ejecutar la inferencia e importación de scores antes de usar este informe."
        )

    return conclusions


def markdown_general_figures(data: dict) -> str:
    figures = data.get("generalFigures", [])
    if not figures:
        return "No se generaron figuras generales para este dataset."
    lines = []
    for figure in figures:
        if not figure.get("exists"):
            continue
        title = display(figure.get("title"), "Figura")
        description = display(figure.get("description"), "")
        rel_path = figure.get("relativePath", "")
        lines.extend([f"### {title}", "", description, "", f"![{title}]({rel_path})", ""])
    return "\n".join(lines).strip() or "No se generaron figuras generales para este dataset."


def markdown_visual_graph_figures(data: dict) -> str:
    visual_graphs = data.get("visualGraphs", [])
    if not visual_graphs:
        return "No hay vistas Viz* disponibles. Ejecute Workflow 08 para generarlas."
    lines = []
    for graph in visual_graphs:
        title = display(graph.get("title"), graph.get("graphId", "VizGraph"))
        graph_id = display(graph.get("graphId"), "")
        description = display(graph.get("description"), "")
        lines.extend([f"### {title}", "", f"`graphId`: `{graph_id}`", "", description, ""])
        if graph.get("svgExists") and graph.get("relativeSvgPath"):
            lines.extend([f"![{title}]({graph['relativeSvgPath']})", ""])
        else:
            lines.extend(["No se generó SVG para esta vista.", ""])
        if graph.get("query"):
            lines.extend(["Consulta Neo4j:", "", "```cypher", graph["query"], "```", ""])
    return "\n".join(lines).strip()


def html_img_card(title: str, description: str, relative_path: str, alt: str) -> str:
    return (
        '<section class="figure-card">'
        f'<h3>{html.escape(title)}</h3>'
        f'<p class="muted">{html.escape(description)}</p>'
        f'<img src="{html.escape(relative_path)}" alt="{html.escape(alt)}">'
        '</section>'
    )


def html_general_figures(data: dict) -> str:
    figures = [figure for figure in data.get("generalFigures", []) if figure.get("exists")]
    if not figures:
        return '<p class="muted">No se generaron figuras generales para este dataset.</p>'
    return "".join(
        html_img_card(
            display(figure.get("title"), "Figura"),
            display(figure.get("description"), ""),
            figure.get("relativePath", ""),
            display(figure.get("title"), "Figura"),
        )
        for figure in figures
    )


def html_visual_graph_figures(data: dict) -> str:
    graphs = data.get("visualGraphs", [])
    if not graphs:
        return '<p class="muted">No hay vistas Viz* disponibles. Ejecute Workflow 08 para generarlas.</p>'
    sections = []
    for graph in graphs:
        title = display(graph.get("title"), graph.get("graphId", "VizGraph"))
        graph_id = display(graph.get("graphId"), "")
        description = display(graph.get("description"), "")
        image = ""
        if graph.get("svgExists") and graph.get("relativeSvgPath"):
            image = f'<img src="{html.escape(graph["relativeSvgPath"])}" alt="{html.escape(graph_id)}">'
        else:
            image = '<p class="muted">No se generó SVG para esta vista.</p>'
        query = graph.get("query") or "Consulta no disponible."
        sections.append(
            '<section class="figure-card">'
            f'<h3>{html.escape(title)}</h3>'
            f'<p><code>{html.escape(graph_id)}</code></p>'
            f'<p class="muted">{html.escape(description)}</p>'
            f'{image}'
            '<h4>Consulta Neo4j Browser</h4>'
            f'<pre>{html.escape(query)}</pre>'
            '</section>'
        )
    return "".join(sections)


def build_informe_interactive_viewer(report: dict) -> str:
    graphs = report.get("graphs", [])
    if not graphs:
        return '<p class="muted">No hay grafos disponibles para el visor interactivo.</p>'
    graph_payload = json.dumps(graphs, ensure_ascii=False).replace("</", "<\\/")
    group_payload = json.dumps(SUBNET_GROUPS, ensure_ascii=False).replace("</", "<\\/")
    options = "".join(
        f'<option value="{html.escape(graph["graphId"])}">{html.escape(display(graph.get("title"), graph["graphId"]))}</option>'
        for graph in graphs
    )
    group_controls = "".join(
        f'<label><input type="checkbox" class="subnet-filter" value="{html.escape(group["key"])}" checked> {html.escape(group["title"])}</label>'
        for group in SUBNET_GROUPS
    )
    script = """
    const infGraphs = JSON.parse(document.getElementById('inf-graphs-data').textContent);
    const infGroups = JSON.parse(document.getElementById('inf-groups-data').textContent);
    const infById = new Map(infGraphs.map(g => [g.graphId, g]));
    const infSvg = document.getElementById('inf-svg');
    const infView = document.getElementById('inf-view');
    const infDetails = document.getElementById('inf-details');
    const infSelector = document.getElementById('inf-selector');
    let infScale = 1, infTx = 0, infTy = 0, infDrag = null;
    function esc(v){ return String(v ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
    function activeGroups(){ return new Set([...document.querySelectorAll('.subnet-filter')].filter(c=>c.checked).map(c=>c.value)); }
    function groupColor(key){ const g = infGroups.find(x => x.key === key); return g ? (g.color || '#94A3B8') : '#94A3B8'; }
    function visible(edge){
      const groups = activeGroups();
      if (!groups.has(edge.sourceGroup) || !groups.has(edge.serviceGroup)) return false;
      if (document.getElementById('inf-only-anom').checked && !edge.pygV2Anomaly) return false;
      return Number(edge.bytes || 0) >= Number(document.getElementById('inf-min-bytes').value || 0);
    }
    function setTransform(){ infView.setAttribute('transform', `translate(${infTx},${infTy}) scale(${infScale})`); }
    function details(kind, obj){ infDetails.innerHTML = `<strong>${esc(kind)}</strong><pre>${esc(JSON.stringify(obj, null, 2))}</pre>`; }
    function renderInf(){
      const graph = infById.get(infSelector.value) || infGraphs[0];
      const edges = (graph.edges || []).filter(visible).slice(0, 160);
      const nodes = new Map();
      for (const e of edges) {
        const did = 'device:' + e.srcIp, sid = 'service:' + e.serviceId;
        if (!nodes.has(did)) nodes.set(did, {id:did, kind:'Device', label:e.srcIp, group:e.sourceGroup, bytes:0});
        if (!nodes.has(sid)) nodes.set(sid, {id:sid, kind:'Service', label:e.serviceLabel || e.serviceId, group:e.serviceGroup, bytes:0});
        nodes.get(did).bytes += Number(e.bytes || 0);
        nodes.get(sid).bytes += Number(e.bytes || 0);
      }
      const devices = [...nodes.values()].filter(n => n.kind === 'Device').sort((a,b)=>b.bytes-a.bytes || a.label.localeCompare(b.label));
      const services = [...nodes.values()].filter(n => n.kind === 'Service').sort((a,b)=>b.bytes-a.bytes || a.label.localeCompare(b.label));
      const height = Math.max(700, 140 + Math.max(devices.length, services.length) * 72);
      infSvg.setAttribute('viewBox', `0 0 1060 ${height}`);
      infView.innerHTML = '<defs><marker id="inf-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0 L10 5 L0 10z" fill="#64748b"/></marker></defs>';
      const pos = new Map();
      const place = (items, x) => {
        const gap = Math.max(58, Math.min(96, (height - 170) / Math.max(items.length - 1, 1)));
        items.forEach((n, i) => pos.set(n.id, {x, y: 90 + i * gap}));
      };
      place(devices, 150); place(services, 800);
      for (const e of edges) {
        const a = pos.get('device:' + e.srcIp), b = pos.get('service:' + e.serviceId);
        if (!a || !b) continue;
        const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
        line.setAttribute('x1', a.x); line.setAttribute('y1', a.y); line.setAttribute('x2', b.x); line.setAttribute('y2', b.y);
        line.setAttribute('stroke', e.pygV2Anomaly && document.getElementById('inf-red-anom').checked ? '#DC2626' : '#94A3B8');
        line.setAttribute('stroke-width', Math.max(2, Math.min(8, 1.5 + Math.log10(Number(e.bytes || 1) + 1))));
        line.setAttribute('opacity', e.pygV2Anomaly ? '0.95' : '0.72');
        line.setAttribute('marker-end', 'url(#inf-arrow)');
        line.addEventListener('click', () => details('Relación', e));
        infView.appendChild(line);
        const label = document.createElementNS('http://www.w3.org/2000/svg', 'text');
        label.setAttribute('x', (a.x + b.x) / 2); label.setAttribute('y', (a.y + b.y) / 2 - 8);
        label.setAttribute('text-anchor', 'middle'); label.setAttribute('font-size', '12'); label.setAttribute('font-weight', '800'); label.setAttribute('fill', '#334155');
        label.textContent = e.bytesHuman || e.totalBytesHuman || '';
        infView.appendChild(label);
      }
      for (const n of [...devices, ...services]) {
        const p = pos.get(n.id); if (!p) continue;
        const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
        const isSvc = n.kind === 'Service';
        const shape = document.createElementNS('http://www.w3.org/2000/svg', isSvc ? 'rect' : 'circle');
        if (isSvc) {
          shape.setAttribute('x', p.x - 82); shape.setAttribute('y', p.y - 32); shape.setAttribute('width', 164); shape.setAttribute('height', 64); shape.setAttribute('rx', 12); shape.setAttribute('fill', '#2196F3'); shape.setAttribute('stroke', '#0D47A1');
        } else {
          shape.setAttribute('cx', p.x); shape.setAttribute('cy', p.y); shape.setAttribute('r', 48); shape.setAttribute('fill', groupColor(n.group)); shape.setAttribute('stroke', '#92400E');
        }
        shape.setAttribute('stroke-width', '2'); g.appendChild(shape);
        String(n.label).match(/.{1,20}/g).slice(0,3).forEach((line, i) => {
          const t = document.createElementNS('http://www.w3.org/2000/svg', 'text');
          t.setAttribute('x', p.x); t.setAttribute('y', p.y - 8 + i * 15); t.setAttribute('text-anchor', 'middle');
          t.setAttribute('font-size', '12'); t.setAttribute('font-weight', '800'); t.setAttribute('fill', isSvc ? '#fff' : '#111827'); t.textContent = line; g.appendChild(t);
        });
        g.addEventListener('click', () => details(n.kind, n));
        infView.appendChild(g);
      }
      details('Grafo filtrado', {graphId: graph.graphId, edges: edges.length, devices: devices.length, services: services.length});
    }
    ['change','input'].forEach(ev => document.querySelectorAll('#inf-selector,.subnet-filter,#inf-red-anom,#inf-only-anom,#inf-min-bytes').forEach(el => el.addEventListener(ev, renderInf)));
    document.getElementById('inf-reset').addEventListener('click', () => { infScale=1; infTx=0; infTy=0; setTransform(); renderInf(); });
    infSvg.addEventListener('wheel', ev => { ev.preventDefault(); infScale = Math.max(.25, Math.min(4, infScale * (ev.deltaY < 0 ? 1.1 : .9))); setTransform(); });
    infSvg.addEventListener('pointerdown', ev => { infDrag = {x:ev.clientX, y:ev.clientY}; });
    infSvg.addEventListener('pointermove', ev => { if (!infDrag) return; infTx += ev.clientX - infDrag.x; infTy += ev.clientY - infDrag.y; infDrag = {x:ev.clientX, y:ev.clientY}; setTransform(); });
    infSvg.addEventListener('pointerup', () => { infDrag = null; });
    renderInf();
    """
    return f"""
    <div class="live-viewer">
      <div class="viewer-toolbar">
        <label>Grafo <select id="inf-selector">{options}</select></label>
        <fieldset><legend>Subredes</legend>{group_controls}</fieldset>
        <label><input type="checkbox" id="inf-red-anom" checked> anomalías en rojo</label>
        <label><input type="checkbox" id="inf-only-anom"> solo anomalías</label>
        <label>Min bytes <input id="inf-min-bytes" type="number" min="0" value="1"></label>
        <button type="button" id="inf-reset">Reset vista</button>
      </div>
      <svg id="inf-svg" viewBox="0 0 1060 700"><g id="inf-view"></g></svg>
      <aside class="viewer-side">
        <div id="inf-details" class="details"></div>
      </aside>
    </div>
    <script id="inf-graphs-data" type="application/json">{graph_payload}</script>
    <script id="inf-groups-data" type="application/json">{group_payload}</script>
    <script>{script}</script>
    """


def build_informe_html(data: dict) -> str:
    report = data.get("confirmedCommunicationsReport", {})
    global_summary = data.get("globalSummary", {})
    if not report.get("available"):
        body = "<p>No hay comunicaciones con bytes &gt; 0 disponibles para generar el informe ejecutivo.</p>"
    else:
        graph_sections = []
        for graph in report.get("graphs", []):
            graph_sections.append(
                '<section class="graph-card">'
                f'<h3>{html.escape(display(graph.get("title"), graph.get("graphId")))}</h3>'
                f'<p class="muted">{html.escape(display(graph.get("description"), ""))}</p>'
                f'<p class="muted">Relaciones candidatas: <strong>{html.escape(str(graph.get("candidateEdges", 0)))}</strong> · mostradas: <strong>{html.escape(str(graph.get("selectedEdges", 0)))}</strong> · nodos: <strong>{html.escape(str(graph.get("nodes", 0)))}</strong>.</p>'
                f'{graph.get("svg", "")}'
                '</section>'
            )

        group_columns = [
            ("title", "Grupo"),
            ("prefix", "IPs origen"),
            ("activeIps", "IPs activas"),
            ("flows", "Flows"),
            ("bytesHuman", "Bytes agregados"),
            ("anomalousIps", "IPs con anomalías"),
        ]
        source_columns = [
            ("ip", "IP"),
            ("role", "Rol contexto"),
            ("network", "Red contexto"),
            ("flows", "Flujos"),
            ("bytesHuman", "Bytes agregados"),
            ("uniqueServices", "Servicios"),
            ("pygV2AnomalyCount", "Rel. anómalas"),
            ("maxPygV2Score", "Max score"),
        ]
        edge_columns = [
            ("srcIp", "Device origen"),
            ("srcContextRole", "Rol contexto"),
            ("sourceGroupTitle", "Red origen"),
            ("serviceLabel", "Service"),
            ("serviceGroupTitle", "Red service"),
            ("flows", "Flows"),
            ("bytesHuman", "Bytes"),
            ("windows", "Ventanas"),
            ("pygV2AnomalyCount", "Rel. anómalas"),
            ("maxPygV2Score", "Max score"),
        ]
        anomaly_ip_columns = [
            ("ip", "IP"),
            ("role", "Rol contexto"),
            ("sourceGroupTitle", "Grupo"),
            ("anomalyRelations", "Rel. anómalas"),
            ("flows", "Flows"),
            ("bytesHuman", "Bytes"),
            ("uniqueServices", "Servicios"),
            ("maxScore", "Max score"),
        ]
        anomaly_service_columns = [
            ("serviceLabel", "Servicio/puerto"),
            ("serviceGroupTitle", "Grupo"),
            ("serviceScope", "Scope"),
            ("serviceKind", "Kind"),
            ("anomalyRelations", "Rel. anómalas"),
            ("uniqueSources", "IPs origen"),
            ("flows", "Flows"),
            ("bytesHuman", "Bytes"),
            ("maxScore", "Max score"),
        ]
        window_columns = [
            ("windowId", "Window"),
            ("start", "Inicio"),
            ("end", "Fin"),
            ("anomalyRelations", "Rel. anómalas"),
            ("anomalyBytesHuman", "Bytes anómalos"),
            ("uniqueSources", "IPs"),
            ("uniqueServices", "Servicios"),
            ("maxScore", "Max score"),
        ]

        body = f"""
  <section id="resumen">
    <h2>Resumen ejecutivo</h2>
    <div class="cards">
      <article><span>Modelo activo</span><strong>{html.escape(display(global_summary.get("activeModelType"), report.get("modelType", "pyg_gnn_v2")))}</strong></article>
      <article><span>Relaciones scoreadas</span><strong>{html.escape(str(global_summary.get("scoredRelationships", 0)))}</strong></article>
      <article><span>Relaciones anómalas</span><strong>{html.escape(str(global_summary.get("anomalyRelationships", 0)))}</strong></article>
      <article><span>Comunicaciones confirmadas</span><strong>{html.escape(str(report.get("confirmedEdgesCandidateCount", 0)))}</strong></article>
    </div>
    <p>Este informe muestra comunicaciones reales con <strong>bytes &gt; 0</strong> entre IPs origen y servicios confirmados/observados. La dirección del grafo es <code>Device origen -&gt; Service</code>. Se excluyen las relaciones sin intercambio de bytes para evitar representar escaneos sin tráfico útil.</p>
    <p>Las etiquetas de cada relación muestran los bytes agregados. En los mapas con anomalías, una relación roja significa que al menos una observación de esa comunicación fue marcada como anómala por <code>pyg_gnn_v2</code>. No implica causalidad fuerte.</p>
    <p>La GNN no asigna nombres semánticos a las anomalías. El modelo genera <code>reconstructionError</code>, <code>anomalyScore</code> e <code>isAnomaly</code>; roles y redes proceden solo de <code>entorno_empresa.yaml</code>.</p>
  </section>

  <section id="visor">
    <h2>Visor interactivo de comunicaciones reales</h2>
    <p class="muted">Permite ocultar/mostrar subredes, colorear anomalías, mostrar solo anomalías, ajustar bytes mínimos y hacer zoom/pan sobre un mapa bipartito Device -&gt; Service.</p>
    {build_informe_interactive_viewer(report)}
  </section>

  <section id="grupos">
    <h2>Grupos de IPs origen activas</h2>
    {html_table(report.get("subnetGroups", []), group_columns)}
  </section>

  <section id="detalle-ip">
    <h2>Detalle por IP origen</h2>
    {html_table(report.get("sourceIps", []), source_columns)}
  </section>

  <section id="grafos">
    <h2>Grafos de comunicaciones reales</h2>
    <p class="muted">Se muestran mapas resumidos para que sean legibles en defensa/demo. Las tablas posteriores conservan el detalle principal de relaciones y anomalías.</p>
    {''.join(graph_sections)}
  </section>

  <section id="relaciones">
    <h2>Relaciones con más bytes</h2>
    {html_table(report.get("confirmedEdgesTable", []), edge_columns)}
    <h2>Relaciones marcadas como anómalas por GNN v2</h2>
    {html_table(report.get("pygV2AnomalyEdgesTable", []), edge_columns)}
  </section>

  <section id="anomalias">
    <h2>IPs que más aparecen en flujos anómalos GNN v2</h2>
    {render_top_bar_svg(report.get("anomalousIps", []), "ip", "anomalyRelations", "Top IPs por relaciones anómalas PyG v2")}
    {html_table(report.get("anomalousIps", []), anomaly_ip_columns)}
  </section>

  <section id="timeline">
    <h2>Línea temporal de anomalías</h2>
    <p>Reconstrucción temporal aproximada desde el inicio del dataset. Los picos indican ventanas donde el modelo concentró más relaciones anómalas.</p>
    {render_timeline_svg(report.get("timeline", []))}
    <h3>Ventanas con más anomalías</h3>
    {html_table(report.get("topWindows", []), window_columns)}
  </section>

  <section id="servicios">
    <h2>Servicios y puertos más afectados</h2>
    {render_top_bar_svg(report.get("anomalousServices", []), "serviceLabel", "anomalyRelations", "Top servicios/puertos por anomalías PyG v2")}
    {html_table(report.get("anomalousServices", []), anomaly_service_columns)}
  </section>
"""

    style = """
    :root { color-scheme: light; --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --bg:#f8fafc; --panel:#ffffff; --accent:#2563eb; --danger:#dc2626; }
    body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: var(--ink); background: var(--bg); }
    header { padding: 24px 32px; background: #111827; color: white; }
    header h1 { margin: 0 0 8px; font-size: 2rem; }
    header p { margin: 0; color: #cbd5e1; max-width: 1100px; }
    main { max-width: 1280px; margin: 0 auto; padding: 24px; }
    nav { display: flex; flex-wrap: wrap; gap: 10px; margin: 0 0 22px; }
    nav a { color: #1d4ed8; text-decoration: none; background: #dbeafe; border: 1px solid #bfdbfe; padding: 7px 10px; border-radius: 6px; font-weight: 700; }
    section { margin: 24px 0; }
    .cards { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
    article { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }
    article span { display: block; color: var(--muted); font-size: .86rem; }
    article strong { display: block; margin-top: 5px; font-size: 1.25rem; }
    table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 8px; overflow: hidden; font-size: .88rem; }
    th, td { border-bottom: 1px solid var(--line); padding: 8px 9px; text-align: left; vertical-align: top; }
    th { background: #f1f5f9; color: #334155; font-weight: 800; }
    tr:last-child td { border-bottom: 0; }
    .muted { color: var(--muted); }
    code { background: #e2e8f0; padding: 1px 5px; border-radius: 4px; }
    .graph-card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 16px; overflow-x: auto; }
    .graph-card svg, .chart svg { max-width: 100%; height: auto; display: block; }
    .live-viewer { display: grid; grid-template-columns: minmax(0, 1fr) 330px; gap: 14px; background: #fff; border: 1px solid var(--line); border-radius: 10px; padding: 14px; }
    .viewer-toolbar { grid-column: 1 / -1; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    .viewer-toolbar fieldset { border: 1px solid var(--line); border-radius: 8px; display: flex; flex-wrap: wrap; gap: 8px; padding: 6px 10px; }
    .viewer-toolbar legend { padding: 0 4px; color: var(--muted); font-weight: 700; }
    .viewer-toolbar input, .viewer-toolbar select, .viewer-toolbar button, .viewer-side input, .viewer-side button { font: inherit; padding: 6px 8px; border: 1px solid #cbd5e1; border-radius: 6px; background: #fff; }
    #inf-svg { width: 100%; min-height: 680px; border: 1px solid var(--line); border-radius: 8px; background: #ffffff; cursor: grab; touch-action: none; }
    #inf-svg:active { cursor: grabbing; }
    .viewer-side { border: 1px solid var(--line); border-radius: 8px; padding: 12px; overflow: auto; max-height: 760px; }
    .viewer-side pre, .details pre { white-space: pre-wrap; word-break: break-word; background: #0f172a; color: #e2e8f0; border-radius: 8px; padding: 10px; font-size: .76rem; }
    @media (max-width: 900px) { .cards { grid-template-columns: 1fr 1fr; } main { padding: 14px; } }
    @media (max-width: 900px) { .live-viewer { grid-template-columns: 1fr; } }
    @media (max-width: 560px) { .cards { grid-template-columns: 1fr; } }
    """
    nav = " ".join(
        f'<a href="#{anchor}">{title}</a>'
        for anchor, title in [
            ("resumen", "Resumen"),
            ("visor", "Visor"),
            ("grupos", "Grupos"),
            ("detalle-ip", "IPs"),
            ("grafos", "Grafos"),
            ("relaciones", "Relaciones"),
            ("anomalias", "IPs anómalas"),
            ("timeline", "Timeline"),
            ("servicios", "Servicios"),
        ]
    )
    return f"""<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Informe de comunicaciones reales</title>
  <style>{style}</style>
</head>
<body>
  <header>
    <h1>Informe de comunicaciones reales y anomalías GNN v2</h1>
    <p>Mapa ejecutivo de comunicaciones con bytes de información entre subredes conocidas y servicios observados. No usa labels/fases como features; solo como metadatos de explicación si existen.</p>
  </header>
  <main>
    <nav>{nav}</nav>
    {body}
  </main>
</body>
</html>
"""


def render_top_bar_svg(rows: list[dict], label_key: str, value_key: str, title: str, limit: int = 12) -> str:
    selected = [row for row in rows if as_float(row.get(value_key)) > 0][:limit]
    if not selected:
        return '<p class="muted">No disponible en este dataset.</p>'
    width = 1120
    height = 66 + len(selected) * 34
    left = 260
    max_value = max(as_float(row.get(value_key)) for row in selected) or 1.0
    parts = [
        f'<div class="chart"><svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="18" y="30" font-size="20" font-weight="800" fill="#0f172a">{html.escape(title)}</text>',
    ]
    for index, row in enumerate(selected):
        y = 54 + index * 34
        value = as_float(row.get(value_key))
        bar_w = max(3, int((width - left - 120) * (value / max_value)))
        label = truncate_text(row.get(label_key), 34)
        parts.append(f'<text x="18" y="{y + 16}" font-size="12" fill="#334155">{html.escape(label)}</text>')
        parts.append(f'<rect x="{left}" y="{y}" width="{bar_w}" height="20" rx="4" fill="#DC2626" opacity="0.82"/>')
        parts.append(f'<text x="{left + bar_w + 8}" y="{y + 15}" font-size="12" font-weight="700" fill="#334155">{html.escape(str(as_int(value)))}</text>')
    parts.append("</svg></div>")
    return "".join(parts)


def build_markdown(data: dict) -> str:
    global_summary = data["globalSummary"]
    network_scope = data.get("networkScope", {})
    anomaly_summary = data["anomalySummary"]
    topology = data["topology"]
    conclusions = build_conclusions(data)

    top_anomaly_columns = [
        ("srcIp", "srcIp"),
        ("srcContextRole", "srcContextRole"),
        ("srcContextNetwork", "srcContextNetwork"),
        ("srcScope", "srcScope"),
        ("srcAssetScope", "srcAssetScope"),
        ("sourceNetworkZone", "sourceNetworkZone"),
        ("serviceId", "serviceId"),
        ("port", "port"),
        ("proto", "proto"),
        ("serviceScope", "serviceScope"),
        ("serviceKind", "serviceKind"),
        ("windowId", "windowId"),
        ("phase", "phase"),
        ("label", "label"),
        ("score", "score"),
        ("flows", "flows"),
        ("bytes", "bytes"),
    ]
    suspicious_columns = [
        ("ip", "ip"),
        ("role", "role"),
        ("network", "network"),
        ("scope", "scope"),
        ("assetScope", "assetScope"),
        ("networkZone", "networkZone"),
        ("anomalyCount", "anomalyCount"),
        ("maxScore", "maxScore"),
        ("uniqueServices", "uniqueServices"),
        ("phases", "phases"),
        ("labels", "labels"),
    ]
    service_columns = [
        ("serviceId", "serviceId"),
        ("serviceIp", "serviceIp"),
        ("port", "port"),
        ("proto", "proto"),
        ("serviceScope", "serviceScope"),
        ("serviceKind", "serviceKind"),
        ("networkZone", "networkZone"),
        ("anomalyCount", "anomalyCount"),
        ("uniqueSources", "uniqueSources"),
        ("maxScore", "maxScore"),
        ("phases", "phases"),
        ("labels", "labels"),
    ]
    timeline_columns = [
        ("windowId", "windowId"),
        ("start", "start"),
        ("end", "end"),
        ("phase", "phase"),
        ("anomalyCount", "anomalyCount"),
        ("maxScore", "maxScore"),
        ("meanScore", "meanScore"),
        ("topSourceIps", "topSourceIps"),
        ("topServices", "topServices"),
        ("topLabels", "topLabels"),
    ]
    case_columns = [
        ("caseId", "caseId"),
        ("title", "title"),
        ("severity", "severity"),
        ("srcIp", "srcIp"),
        ("serviceId", "serviceId"),
        ("windowId", "windowId"),
        ("phase", "phase"),
        ("label", "label"),
        ("anomalyScore", "anomalyScore"),
    ]
    graph_columns = [
        ("graphId", "graphId"),
        ("title", "title"),
        ("description", "description"),
        ("mode", "mode"),
        ("period", "period"),
        ("nodes", "nodes"),
        ("relationships", "relationships"),
        ("query", "query"),
    ]
    internal_map_columns = [
        ("graphId", "graphId"),
        ("title", "title"),
        ("mode", "mode"),
        ("period", "period"),
        ("nodes", "nodes"),
        ("relationships", "relationships"),
        ("deviceCount", "devices"),
        ("serviceCount", "services"),
        ("candidateEdges", "candidateEdges"),
        ("selectedEdges", "selectedEdges"),
    ]

    phase_note = (
        "La secuencia agrupa por fase cuando existe el metadato `dominantAttackPhase`."
        if anomaly_summary["hasPhaseData"]
        else "No se han detectado fases pobladas; la secuencia se agrupa por ventanas temporales anómalas."
    )

    visual_section = markdown_table(
        data["visualGraphs"],
        graph_columns,
        "No hay vistas Viz* disponibles. Ejecute Workflow 08 para generarlas.",
    )
    internal_maps = data.get("internalCommunicationMaps", {})
    scenario_maps = data.get("scenarioCommunicationMaps", {})
    model_comparison = data.get("modelComparison", {})
    model_rows = model_rows_from_comparison(model_comparison)
    for row in model_rows:
        row["model"] = row.pop("label")
    model_columns = [
        ("model", "modelo"),
        ("precision", "precision"),
        ("recall", "recall"),
        ("f1", "f1"),
        ("prAuc", "prAuc"),
        ("anomalyRate", "anomalyRate"),
        ("anomalyRows", "anomalyRows"),
        ("rowsScored", "rowsScored"),
        ("usesPytorchGeometric", "PyG"),
        ("usesMessagePassing", "messagePassing"),
        ("usesEdgeAttrInMessagePassing", "edgeAttrMessagePassing"),
    ]
    scenario_map_columns = [
        ("graphId", "graphId"),
        ("title", "title"),
        ("period", "period"),
        ("nodes", "nodes"),
        ("relationships", "relationships"),
        ("deviceCount", "devices"),
        ("serviceCount", "services"),
        ("attackerIncluded", "attackerIncluded"),
        ("candidateEdges", "candidateEdges"),
        ("selectedEdges", "selectedEdges"),
    ]
    attacker_columns = [
        ("graphId", "graphId"),
        ("attacker", "attacker"),
        ("service", "service"),
        ("serviceNetwork", "serviceNetwork"),
        ("bytes", "bytes"),
        ("flows", "flows"),
        ("phases", "phases"),
        ("anomalies", "anomalies"),
        ("maxScore", "maxScore"),
    ]

    lines = [
        "# Informe automático de análisis de tráfico",
        "",
        "## 1. Resumen ejecutivo",
        "",
        f"- Fecha de generación: `{data['generatedAt']}`",
        f"- IPs observadas en grafo: `{global_summary['observedIps']}`",
        f"- Activos protegidos: `{network_scope.get('protectedEnterpriseAssets', 0)}`",
        f"- Activos conocidos del escenario: `{network_scope.get('knownScenarioAssets', 0)}`",
        f"- Endpoints externos observados: `{network_scope.get('externalObservedEndpoints', network_scope.get('externalEndpoints', 0))}`",
        f"- Endpoints especiales observados: `{network_scope.get('specialEndpoints', 0)}`",
        f"- Endpoints de servicio observados: `{global_summary['observedServiceEndpoints']}`",
        f"- Endpoints de servicio sobre activos empresariales: `{data.get('serviceScope', {}).get('enterpriseServiceEndpointsObserved', 0)}`",
        f"- Servicios candidatos: `{data.get('serviceScope', {}).get('candidateEnterpriseServices', 0)}`",
        f"- Puertos posiblemente escaneados: `{data.get('serviceScope', {}).get('scannedPortEndpoints', 0)}`",
        f"- Ventanas temporales: `{global_summary['timeWindows']}`",
        f"- Relaciones scoreadas: `{global_summary['scoredRelationships']}`",
        f"- Relaciones anómalas: `{global_summary['anomalyRelationships']}`",
        f"- Ventanas anómalas: `{global_summary['anomalyWindows']}`",
        f"- Score máximo: `{display(global_summary['maxAnomalyScore'])}`",
        f"- Score medio: `{display(global_summary['meanAnomalyScore'])}`",
        "",
        "El informe resume actividad anómala observada a partir de scores GNN ya importados en Neo4j. "
        "La lectura temporal es aproximada y no implica causalidad fuerte.",
        "",
        "## Resumen visual",
        "",
        markdown_general_figures(data),
        "",
        "Informe interactivo offline: [abrir `report_interactive.html`](report_interactive.html).",
        "",
        "## Mapa de comunicaciones internas",
        "",
        "Estos mapas son una capa visual agregada, separada del grafo operativo. "
        "Solo muestran relaciones bipartitas `Device interno -> Service interno`, sin nodos `TimeWindow`, "
        "`AttackPhase`, `NetworkZone`, IPs externas ni relaciones por ventana sin agregar.",
        "",
        "- Modo empleados internos: dispositivos con rol `internal_employee_*` consumiendo servicios internos.",
        "- Modo red interna completa: activos internos protegidos o conocidos del escenario consumiendo servicios internos.",
        "- Periodos: antes del ataque, durante el ataque y dataset completo.",
        "- Leyenda: amarillo = Device interno, rojo = Device interno con actividad atacante/anómala, azul = Service interno.",
        "- Cada relación resume bytes, flows, paquetes, ventanas, anomalías y comparación antes/durante.",
        f"- Modelo activo asociado a los scores: `{display(internal_maps.get('activeModelType'), display(global_summary.get('activeModelType'), 'unknown'))}`",
        f"- Empleados internos detectados: `{internal_maps.get('internalEmployeeDeviceCount', 0)}`",
        f"- Devices internos marcados en rojo: `{internal_maps.get('internalAttackerDeviceCount', 0)}`",
        f"- Sin nodos externos en mapas internos: `{display(internal_maps.get('noExternalDevicesInInternalMaps'))}`",
        "",
        markdown_table(
            internal_maps.get("maps", []),
            internal_map_columns,
            "No hay mapas internos disponibles. Ejecute Workflow 08 con `include_internal_communication_maps=true`.",
        ),
        "",
        markdown_visual_graph_figures({
            **data,
            "visualGraphs": [
                graph for graph in data.get("visualGraphs", [])
                if clean_text(graph.get("graphId")).startswith("viz_internal_")
            ],
        }),
        "",
        "## Mapa del escenario completo",
        "",
        "Los mapas internos estrictos no muestran necesariamente al atacante porque filtran IPs externas a la intranet. "
        "En FOX, `192.168.130.77` es `attacker_0` y pertenece a la zona `internet` del escenario de laboratorio.",
        "",
        "Esta sección usa una allowlist explícita de IPs conocidas del escenario, no las miles de IPs destino observadas. "
        "`KnownScenarioAsset` significa IP conocida del laboratorio, no activo interno de empresa. "
        "Las relaciones siguen siendo agregadas `Device -> Service` y no se visualiza el grafo bruto.",
        "",
        f"- IPs conocidas del escenario: `{scenario_maps.get('knownScenarioIpsCount', 0)}`",
        f"- Atacante: `{scenario_maps.get('attackerIp', '192.168.130.77')}`",
        f"- Atacante incluido en mapas scenario: `{display(scenario_maps.get('attackerIncludedInScenarioMaps'))}`",
        f"- Solo IPs de allowlist: `{display(scenario_maps.get('scenarioMapsOnlyKnownScenarioIps'))}`",
        f"- Sin masa de IPs externas: `{display(scenario_maps.get('scenarioMapsNoMassExternalIps'))}`",
        f"- Solo Device -> Service: `{display(scenario_maps.get('scenarioMapsDeviceToServiceOnly'))}`",
        "",
        "Colores: rojo = attacker, amarillo = intranet, morado = DMZ, naranja = firewall, gris azulado = internet conocido. "
        "Las relaciones rojas indican actividad atacante/maliciosa/anómala; las naranjas indican relaciones nuevas durante ataque.",
        "",
        markdown_table(
            scenario_maps.get("maps", []),
            scenario_map_columns,
            "No hay mapas scenario disponibles. Ejecute Workflow 08 con `include_scenario_communication_maps=true`.",
        ),
        "",
        "### Relaciones principales del atacante",
        markdown_table(
            scenario_maps.get("attackerTopRelationships", []),
            attacker_columns,
            "No se observaron relaciones del atacante en los mapas scenario.",
        ),
        "",
        markdown_visual_graph_figures({
            **data,
            "visualGraphs": [
                graph for graph in data.get("visualGraphs", [])
                if clean_text(graph.get("graphId")).startswith("viz_scenario_")
            ],
        }),
        "",
        "## Alcance de red",
        "",
        "NetFlow observa comunicaciones. Una IP externa observada no equivale a activo de la organización, "
        "y un `dstIp:dstPort/proto` observado no equivale automáticamente a servicio real. "
        "La clasificación se basa en `network_scope.yaml` y heurísticas genéricas; no participa en el entrenamiento.",
        "",
        f"- IPs observadas: `{global_summary['observedIps']}`",
        f"- Activos protegidos: `{network_scope.get('protectedEnterpriseAssets', 0)}`",
        f"- Activos conocidos del escenario: `{network_scope.get('knownScenarioAssets', 0)}`",
        f"- Endpoints externos observados: `{network_scope.get('externalObservedEndpoints', network_scope.get('externalEndpoints', 0))}`",
        f"- Endpoints especiales: `{network_scope.get('specialEndpoints', 0)}`",
        f"- Endpoints sin clasificar: `{network_scope.get('unknownObservedEndpoints', 0)}`",
        "",
        "## 2. Topología observada",
        "",
        f"- IPs observadas: `{global_summary['observedIps']}`",
        f"- Activos protegidos: `{network_scope.get('protectedEnterpriseAssets', 0)}`",
        f"- Activos conocidos del escenario: `{network_scope.get('knownScenarioAssets', 0)}`",
        f"- Endpoints externos observados: `{network_scope.get('externalObservedEndpoints', network_scope.get('externalEndpoints', 0))}`",
        f"- Endpoints especiales observados: `{network_scope.get('specialEndpoints', 0)}`",
        f"- Endpoints de servicio observados: `{global_summary['observedServiceEndpoints']}`",
        f"- Endpoints de servicio sobre activos empresariales: `{data.get('serviceScope', {}).get('enterpriseServiceEndpointsObserved', 0)}`",
        f"- Servicios candidatos: `{data.get('serviceScope', {}).get('candidateEnterpriseServices', 0)}`",
        f"- Puertos posiblemente escaneados: `{data.get('serviceScope', {}).get('scannedPortEndpoints', 0)}`",
        f"- Servicios externos observados: `{data.get('serviceScope', {}).get('externalServiceEndpoints', network_scope.get('externalServices', 0))}`",
        f"- Ventanas: `{global_summary['timeWindows']}`",
        "",
        "La clasificación de scope separa el universo observado del inventario analítico de la red. "
        "Las categorías proceden de configuración y metadatos del grafo; no se usan como features del modelo.",
        "",
        "### Segmentos o redes detectadas",
        markdown_table(topology["networks"], [("network", "network"), ("devices", "devices")], "No detectado en este dataset."),
        "",
        "### Roles detectados",
        markdown_table(topology["roles"], [("role", "role"), ("devices", "devices")], "No detectado en este dataset."),
        "",
        "### Activos de la red analizada",
        markdown_table(
            topology["protectedAssets"],
            [("ip", "ip"), ("role", "role"), ("network", "network"), ("assetScope", "assetScope"), ("networkZone", "networkZone"), ("observedRelationships", "observedRelationships"), ("anomalyCount", "anomalyCount"), ("maxScore", "maxScore")],
        ),
        "",
        "### Activos conocidos del escenario",
        markdown_table(
            topology["knownScenarioAssets"],
            [("ip", "ip"), ("role", "role"), ("network", "network"), ("assetScope", "assetScope"), ("networkZone", "networkZone"), ("observedRelationships", "observedRelationships"), ("anomalyCount", "anomalyCount"), ("maxScore", "maxScore")],
        ),
        "",
        "### Top activos protegidos/conocidos por relaciones observadas",
        markdown_table(
            topology["topDevices"],
            [("ip", "ip"), ("role", "role"), ("network", "network"), ("assetScope", "assetScope"), ("scope", "scope"), ("networkZone", "networkZone"), ("observedRelationships", "observedRelationships"), ("anomalyCount", "anomalyCount"), ("maxScore", "maxScore")],
        ),
        "",
        "### Servicios candidatos",
        markdown_table(
            topology["candidateEnterpriseServices"],
            [("serviceId", "serviceId"), ("serviceIp", "serviceIp"), ("port", "port"), ("proto", "proto"), ("serviceScope", "serviceScope"), ("serviceKind", "serviceKind"), ("observedWindows", "observedWindows"), ("uniqueSources", "uniqueSources"), ("observedRelationships", "observedRelationships"), ("anomalyCount", "anomalyCount"), ("maxScore", "maxScore")],
        ),
        "",
        "### Puertos observados por escaneo",
        markdown_table(
            topology["scannedPorts"],
            [("serviceIp", "serviceIp"), ("scannedPortEndpoints", "scannedPortEndpoints"), ("observedRelationships", "observedRelationships"), ("observedWindows", "observedWindows"), ("flows", "flows"), ("maxScore", "maxScore"), ("samplePorts", "samplePorts"), ("phases", "phases"), ("labels", "labels")],
        ),
        "",
        "### Endpoints externos observados",
        markdown_table(
            topology["externalEndpoints"],
            [("ip", "ip"), ("role", "role"), ("network", "network"), ("networkZone", "networkZone"), ("observedRelationships", "observedRelationships"), ("anomalyCount", "anomalyCount"), ("maxScore", "maxScore")],
            "No detectado en este dataset.",
        ),
        "",
        "### Servicios externos observados",
        markdown_table(
            topology["externalServices"],
            [("serviceId", "serviceId"), ("serviceIp", "serviceIp"), ("port", "port"), ("proto", "proto"), ("networkZone", "networkZone"), ("observedRelationships", "observedRelationships"), ("anomalyCount", "anomalyCount"), ("maxScore", "maxScore")],
            "No detectado en este dataset.",
        ),
        "",
        "### Entidades especiales observadas",
        markdown_table(
            topology["specialEndpoints"],
            [("ip", "ip"), ("role", "role"), ("network", "network"), ("networkZone", "networkZone"), ("observedRelationships", "observedRelationships")],
            "No detectado en este dataset.",
        ),
        "",
        "### Servicios especiales observados",
        markdown_table(
            topology["specialServices"],
            [("serviceId", "serviceId"), ("serviceIp", "serviceIp"), ("port", "port"), ("proto", "proto"), ("networkZone", "networkZone"), ("observedRelationships", "observedRelationships")],
            "No detectado en este dataset.",
        ),
        "",
        "### Top puertos/protocolos",
        markdown_table(
            topology["topPortsProtocols"],
            [("port", "port"), ("proto", "proto"), ("observedRelationships", "observedRelationships"), ("anomalyCount", "anomalyCount"), ("maxScore", "maxScore")],
        ),
        "",
        "## 3. Resultados del modelo de anomalías",
        "",
        f"- Relaciones analizadas: `{anomaly_summary['scoredRelationships']}`",
        f"- Relaciones anómalas: `{anomaly_summary['anomalyRelationships']}`",
        f"- Tasa de anomalía: `{rounded(anomaly_summary['anomalyRate'] * 100, 4)}%`",
        f"- Threshold observado: `{display(anomaly_summary['anomalyThreshold'])}`",
        f"- Modelo activo en Neo4j: `{global_summary.get('activeModelType', model_comparison.get('activeModelType', 'unknown'))}`",
        "",
        "El score activo procede del modelo actualmente importado en Neo4j. "
        "El baseline conserva un autoencoder de aristas; `pyg_gnn_v1` introduce GraphSAGE con message passing; "
        "`pyg_gnn_v2` introduce message passing edge-aware con `edge_attr`.",
        "",
        "## Comparativa de modelos",
        "",
        markdown_table(model_rows, model_columns, "Comparativa no disponible."),
        "",
        model_comparison.get("interpretation", ""),
        "",
        "## Evolución de modelos",
        "",
        "- `edge_autoencoder_baseline_v1`: baseline de aristas, no GNN real.",
        "- `pyg_gnn_v1`: GNN real con PyTorch Geometric y GraphSAGE; usa `edge_index`, pero no `edge_attr` dentro de la convolución.",
        "- `pyg_gnn_v2`: GNN edge-aware; usa `edge_attr` durante message passing y message graph limpio de entrenamiento.",
        "",
        "Las etiquetas y fases se usan solo para evaluación y explicación.",
        "",
        "## 4. Anomalías principales",
        "",
        markdown_table(data["topAnomalies"], top_anomaly_columns),
        "",
        "## 5. IPs sospechosas",
        "",
        "Una IP sospechosa se prioriza por número de relaciones anómalas, score máximo y diversidad de servicios afectados. "
        "Si existe un rol explícito de atacante, se muestra solo como metadato explicativo.",
        "",
        markdown_table(data["suspiciousIps"], suspicious_columns),
        "",
        "## 6. Servicios afectados",
        "",
        markdown_table(data["affectedServices"], service_columns),
        "",
        "## 7. Secuencia temporal de actividad anómala",
        "",
        phase_note,
        "",
        "La secuencia representa una reconstrucción temporal aproximada basada en ventanas con anomalías detectadas. "
        "No implica causalidad fuerte.",
        "",
        markdown_table(data["attackTimeline"], timeline_columns),
        "",
        "## 8. Casos de anomalía",
        "",
        "Se listan nodos `AnomalyCase` si existen. Si no existen, se derivan casos directamente de relaciones anómalas.",
        "",
        markdown_table(data["anomalyCases"], case_columns),
        "",
        "## 9. Vistas gráficas disponibles",
        "",
        visual_section,
        "",
        "## Grafos visuales automáticos",
        "",
        markdown_visual_graph_figures(data),
        "",
        "## 10. Conclusiones automáticas",
        "",
    ]
    lines.extend(f"- {conclusion}" for conclusion in conclusions)
    lines.extend(
        [
            "",
            "## 11. Limitaciones",
            "",
            "- El baseline `edge_autoencoder_baseline` usa un autoencoder de aristas/features derivadas del grafo y no es una GNN real.",
            "- `pyg_gnn_v1` introduce una GNN real con PyTorch Geometric y message passing, pero su mejora no está garantizada y debe evaluarse experimentalmente.",
            "- Las etiquetas, fases y roles se usan solo para evaluación y explicación.",
            "- El scope de red separa activos propios, externos y especiales para interpretación; no participa en el entrenamiento.",
            "- La detección depende del umbral de anomalía.",
            "- La reconstrucción temporal es aproximada.",
            "- El informe se basa en los datos ya importados en Neo4j.",
            "",
        ]
    )
    return "\n".join(lines)


def build_html(data: dict) -> str:
    global_summary = data["globalSummary"]
    network_scope = data.get("networkScope", {})
    anomaly_summary = data["anomalySummary"]
    style = """
    body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 32px; color: #17202a; }
    h1, h2 { color: #102a43; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin: 18px 0; }
    .card { border: 1px solid #d9e2ec; border-radius: 8px; padding: 14px; background: #f8fbff; }
    .card strong { display: block; font-size: 0.82rem; color: #52606d; }
    .card span { font-size: 1.35rem; font-weight: 700; }
    .figure-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 18px; margin: 18px 0 28px; }
    .figure-card { border: 1px solid #d9e2ec; border-radius: 8px; padding: 14px; background: #ffffff; }
    .figure-card img { max-width: 100%; height: auto; border: 1px solid #edf2f7; border-radius: 6px; background: #fff; }
    table { border-collapse: collapse; width: 100%; margin: 14px 0 24px; font-size: 0.9rem; }
    th, td { border: 1px solid #d9e2ec; padding: 7px 9px; text-align: left; vertical-align: top; }
    th { background: #edf2f7; }
    .muted { color: #65758b; }
    pre { background: #102a43; color: #f0f4f8; padding: 12px; border-radius: 6px; overflow-x: auto; }
    nav a { margin-right: 12px; }
    """
    sections = [
        ("visual", "Resumen visual"),
        ("mapa-interno", "Mapa interno"),
        ("mapa-scenario", "Mapa scenario"),
        ("topologia", "Topología"),
        ("modelo", "Modelo"),
        ("anomalias", "Anomalías"),
        ("ips", "IPs sospechosas"),
        ("servicios", "Servicios"),
        ("timeline", "Timeline"),
        ("casos", "Casos"),
        ("vistas", "Vistas"),
        ("grafos-visual", "Grafos visuales"),
        ("limitaciones", "Limitaciones"),
    ]
    cards = [
        ("IPs observadas", global_summary["observedIps"]),
        ("Activos protegidos", network_scope.get("protectedEnterpriseAssets", 0)),
        ("Activos conocidos", network_scope.get("knownScenarioAssets", 0)),
        ("Endpoints externos", network_scope.get("externalObservedEndpoints", network_scope.get("externalEndpoints", 0))),
        ("Endpoints especiales", network_scope.get("specialEndpoints", 0)),
        ("Servicios observados", global_summary["observedServiceEndpoints"]),
        ("Servicios candidatos", data.get("serviceScope", {}).get("candidateEnterpriseServices", 0)),
        ("Puertos escaneados", data.get("serviceScope", {}).get("scannedPortEndpoints", 0)),
        ("Ventanas", global_summary["timeWindows"]),
        ("Relaciones scoreadas", global_summary["scoredRelationships"]),
        ("Relaciones anómalas", global_summary["anomalyRelationships"]),
        ("Ventanas anómalas", global_summary["anomalyWindows"]),
        ("Score máximo", display(global_summary["maxAnomalyScore"])),
        ("Score medio", display(global_summary["meanAnomalyScore"])),
    ]
    card_html = "".join(f"<div class=\"card\"><strong>{html.escape(k)}</strong><span>{html.escape(str(v))}</span></div>" for k, v in cards)
    nav = " ".join(f"<a href=\"#{anchor}\">{html.escape(title)}</a>" for anchor, title in sections)
    visual_queries = "\n\n".join(graph.get("query", "") for graph in data["visualGraphs"] if graph.get("query"))
    if not visual_queries:
        visual_queries = "No hay vistas Viz* disponibles. Ejecute Workflow 08 para generarlas."
    model_comparison = data.get("modelComparison", {})
    model_rows = model_rows_from_comparison(model_comparison)
    for row in model_rows:
        row["model"] = row.pop("label")
    model_columns = [
        ("model", "modelo"),
        ("precision", "precision"),
        ("recall", "recall"),
        ("f1", "f1"),
        ("prAuc", "prAuc"),
        ("anomalyRate", "anomalyRate"),
        ("anomalyRows", "anomalyRows"),
        ("rowsScored", "rowsScored"),
        ("usesPytorchGeometric", "PyG"),
        ("usesMessagePassing", "messagePassing"),
        ("usesEdgeAttrInMessagePassing", "edgeAttrMessagePassing"),
    ]
    internal_maps = data.get("internalCommunicationMaps", {})
    internal_map_columns = [
        ("graphId", "graphId"),
        ("title", "title"),
        ("mode", "mode"),
        ("period", "period"),
        ("nodes", "nodes"),
        ("relationships", "relationships"),
        ("deviceCount", "devices"),
        ("serviceCount", "services"),
        ("candidateEdges", "candidateEdges"),
        ("selectedEdges", "selectedEdges"),
    ]
    internal_visual_graphs = [
        graph for graph in data.get("visualGraphs", [])
        if clean_text(graph.get("graphId")).startswith("viz_internal_")
    ]
    scenario_maps = data.get("scenarioCommunicationMaps", {})
    scenario_visual_graphs = [
        graph for graph in data.get("visualGraphs", [])
        if clean_text(graph.get("graphId")).startswith("viz_scenario_")
    ]
    scenario_map_columns = [
        ("graphId", "graphId"),
        ("title", "title"),
        ("period", "period"),
        ("nodes", "nodes"),
        ("relationships", "relationships"),
        ("deviceCount", "devices"),
        ("serviceCount", "services"),
        ("attackerIncluded", "attackerIncluded"),
        ("candidateEdges", "candidateEdges"),
        ("selectedEdges", "selectedEdges"),
    ]
    attacker_columns = [
        ("graphId", "graphId"),
        ("attacker", "attacker"),
        ("service", "service"),
        ("serviceNetwork", "serviceNetwork"),
        ("bytes", "bytes"),
        ("flows", "flows"),
        ("phases", "phases"),
        ("anomalies", "anomalies"),
        ("maxScore", "maxScore"),
    ]

    return f"""<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>Informe automático de análisis de tráfico</title>
  <style>{style}</style>
</head>
<body>
  <h1>Informe automático de análisis de tráfico</h1>
  <p class="muted">Generado en {html.escape(data['generatedAt'])}. Este informe resume actividad anómala observada; no afirma causalidad fuerte.</p>
  <nav>{nav}</nav>
  <div class="grid">{card_html}</div>

  <h2 id="visual">Resumen visual</h2>
  <p class="muted">Figuras generadas automáticamente a partir de los datos agregados del grafo.</p>
  <p><a href="report_interactive.html">Abrir informe interactivo de grafos visuales</a></p>
  <div class="figure-grid">{html_general_figures(data)}</div>

  <h2 id="mapa-interno">Mapa de comunicaciones internas</h2>
  <p>Estos mapas son una capa visual agregada y separada del grafo operativo. Solo muestran relaciones bipartitas <code>Device interno -&gt; Service interno</code>, sin <code>TimeWindow</code>, <code>AttackPhase</code>, <code>NetworkZone</code>, IPs externas ni relaciones por ventana sin agregar.</p>
  <ul>
    <li>Modo empleados internos: roles <code>internal_employee_*</code>.</li>
    <li>Modo red interna completa: activos internos protegidos o conocidos del escenario.</li>
    <li>Periodos: antes del ataque, durante el ataque y dataset completo.</li>
    <li>Leyenda: amarillo = Device interno, rojo = Device interno con actividad atacante/anómala, azul = Service interno.</li>
    <li>Cada relación resume bytes, flows, paquetes, ventanas, anomalías y comparación antes/durante.</li>
  </ul>
  <p class="muted">Modelo activo: <strong>{html.escape(display(internal_maps.get('activeModelType'), display(global_summary.get('activeModelType'), 'unknown')))}</strong>. Empleados internos detectados: <strong>{html.escape(str(internal_maps.get('internalEmployeeDeviceCount', 0)))}</strong>. Devices internos rojos: <strong>{html.escape(str(internal_maps.get('internalAttackerDeviceCount', 0)))}</strong>. Sin externos: <strong>{html.escape(display(internal_maps.get('noExternalDevicesInInternalMaps')))}</strong>.</p>
  {html_table(internal_maps.get('maps', []), internal_map_columns)}
  <div class="figure-grid">{html_visual_graph_figures({**data, 'visualGraphs': internal_visual_graphs})}</div>

  <h2 id="mapa-scenario">Mapa del escenario completo</h2>
  <p>Los mapas internos estrictos no muestran necesariamente al atacante porque filtran IPs externas a la intranet. En FOX, <code>192.168.130.77</code> es <code>attacker_0</code> y pertenece a la zona internet del escenario de laboratorio.</p>
  <p>Estos mapas usan una allowlist explícita de IPs conocidas del escenario, no las miles de IPs destino observadas. <code>KnownScenarioAsset</code> significa IP conocida del laboratorio, no necesariamente activo interno empresarial.</p>
  <ul>
    <li>IPs conocidas del escenario: <strong>{html.escape(str(scenario_maps.get('knownScenarioIpsCount', 0)))}</strong>.</li>
    <li>Atacante: <strong>{html.escape(display(scenario_maps.get('attackerIp'), '192.168.130.77'))}</strong>.</li>
    <li>Atacante incluido: <strong>{html.escape(display(scenario_maps.get('attackerIncludedInScenarioMaps')))}</strong>.</li>
    <li>Solo allowlist: <strong>{html.escape(display(scenario_maps.get('scenarioMapsOnlyKnownScenarioIps')))}</strong>.</li>
    <li>Sin masa de IPs externas: <strong>{html.escape(display(scenario_maps.get('scenarioMapsNoMassExternalIps')))}</strong>.</li>
    <li>Solo Device -&gt; Service: <strong>{html.escape(display(scenario_maps.get('scenarioMapsDeviceToServiceOnly')))}</strong>.</li>
  </ul>
  <p class="muted">Colores: rojo = attacker, amarillo = intranet, morado = DMZ, naranja = firewall, gris azulado = internet conocido. Las relaciones rojas indican actividad atacante/maliciosa/anómala; las naranjas, relaciones nuevas durante ataque.</p>
  {html_table(scenario_maps.get('maps', []), scenario_map_columns)}
  <h3>Relaciones principales del atacante</h3>
  {html_table(scenario_maps.get('attackerTopRelationships', []), attacker_columns)}
  <div class="figure-grid">{html_visual_graph_figures({**data, 'visualGraphs': scenario_visual_graphs})}</div>

  <h2>Alcance de red</h2>
  <p class="muted">NetFlow observa comunicaciones: una IP externa observada no equivale a activo propio y un endpoint dstIp:dstPort/proto no equivale automáticamente a servicio real. La clasificación procede de network_scope.yaml y heurísticas genéricas; no es feature del modelo.</p>

  <h2 id="topologia">Topología observada</h2>
  <p class="muted">La clasificación de scope separa el universo observado del inventario analítico de la red. Estas categorías se usan para interpretación y presentación; no son features del modelo.</p>
  <h3>Segmentos/redes</h3>
  {html_table(data['topology']['networks'], [('network', 'network'), ('devices', 'devices')])}
  <h3>Roles</h3>
  {html_table(data['topology']['roles'], [('role', 'role'), ('devices', 'devices')])}
  <h3>Activos protegidos</h3>
  {html_table(data['topology']['protectedAssets'], [('ip', 'ip'), ('role', 'role'), ('network', 'network'), ('assetScope', 'assetScope'), ('networkZone', 'networkZone'), ('observedRelationships', 'observedRelationships'), ('anomalyCount', 'anomalyCount'), ('maxScore', 'maxScore')])}
  <h3>Activos conocidos del escenario</h3>
  {html_table(data['topology']['knownScenarioAssets'], [('ip', 'ip'), ('role', 'role'), ('network', 'network'), ('assetScope', 'assetScope'), ('networkZone', 'networkZone'), ('observedRelationships', 'observedRelationships'), ('anomalyCount', 'anomalyCount'), ('maxScore', 'maxScore')])}
  <h3>Top activos protegidos/conocidos</h3>
  {html_table(data['topology']['topDevices'], [('ip', 'ip'), ('role', 'role'), ('network', 'network'), ('assetScope', 'assetScope'), ('scope', 'scope'), ('networkZone', 'networkZone'), ('observedRelationships', 'observedRelationships'), ('anomalyCount', 'anomalyCount'), ('maxScore', 'maxScore')])}
  <h3>Servicios candidatos</h3>
  {html_table(data['topology']['candidateEnterpriseServices'], [('serviceId', 'serviceId'), ('serviceIp', 'serviceIp'), ('port', 'port'), ('proto', 'proto'), ('serviceScope', 'serviceScope'), ('serviceKind', 'serviceKind'), ('observedWindows', 'observedWindows'), ('uniqueSources', 'uniqueSources'), ('observedRelationships', 'observedRelationships'), ('anomalyCount', 'anomalyCount'), ('maxScore', 'maxScore')])}
  <h3>Puertos observados por escaneo</h3>
  {html_table(data['topology']['scannedPorts'], [('serviceIp', 'serviceIp'), ('scannedPortEndpoints', 'scannedPortEndpoints'), ('observedRelationships', 'observedRelationships'), ('observedWindows', 'observedWindows'), ('flows', 'flows'), ('maxScore', 'maxScore'), ('samplePorts', 'samplePorts'), ('phases', 'phases'), ('labels', 'labels')])}
  <h3>Endpoints externos observados</h3>
  {html_table(data['topology']['externalEndpoints'], [('ip', 'ip'), ('role', 'role'), ('network', 'network'), ('networkZone', 'networkZone'), ('observedRelationships', 'observedRelationships'), ('anomalyCount', 'anomalyCount'), ('maxScore', 'maxScore')])}
  <h3>Servicios externos observados</h3>
  {html_table(data['topology']['externalServices'], [('serviceId', 'serviceId'), ('serviceIp', 'serviceIp'), ('port', 'port'), ('proto', 'proto'), ('networkZone', 'networkZone'), ('observedRelationships', 'observedRelationships'), ('anomalyCount', 'anomalyCount'), ('maxScore', 'maxScore')])}
  <h3>Entidades especiales observadas</h3>
  {html_table(data['topology']['specialEndpoints'], [('ip', 'ip'), ('role', 'role'), ('network', 'network'), ('networkZone', 'networkZone'), ('observedRelationships', 'observedRelationships')])}
  <h3>Servicios especiales observados</h3>
  {html_table(data['topology']['specialServices'], [('serviceId', 'serviceId'), ('serviceIp', 'serviceIp'), ('port', 'port'), ('proto', 'proto'), ('networkZone', 'networkZone'), ('observedRelationships', 'observedRelationships')])}

  <h2 id="modelo">Resultados del modelo de anomalías</h2>
  <p>Relaciones analizadas: <strong>{global_summary['scoredRelationships']}</strong>. Relaciones anómalas: <strong>{global_summary['anomalyRelationships']}</strong>. Tasa: <strong>{rounded(anomaly_summary['anomalyRate'] * 100, 4)}%</strong>. Threshold observado: <strong>{html.escape(display(anomaly_summary['anomalyThreshold']))}</strong>. Modelo activo: <strong>{html.escape(global_summary.get('activeModelType', model_comparison.get('activeModelType', 'unknown')))}</strong>.</p>
  <p>El score activo procede del modelo actualmente importado en Neo4j. El baseline conserva un autoencoder de aristas; <code>pyg_gnn_v1</code> introduce GraphSAGE con message passing; <code>pyg_gnn_v2</code> usa <code>edge_attr</code> durante message passing.</p>

  <h2>Comparativa de modelos</h2>
  {html_table(model_rows, model_columns)}
  <p class="muted">{html.escape(model_comparison.get('interpretation', 'Comparativa no disponible.'))}</p>
  <h2>Evolución de modelos</h2>
  <p class="muted"><code>edge_autoencoder_baseline_v1</code> no es una GNN real. <code>pyg_gnn_v1</code> usa PyTorch Geometric y GraphSAGE con <code>edge_index</code>. <code>pyg_gnn_v2</code> añade propagación edge-aware con <code>edge_attr</code>. Las etiquetas y fases se usan solo para evaluación y explicación.</p>

  <h2 id="anomalias">Anomalías principales</h2>
  {html_table(data['topAnomalies'], [('srcIp', 'srcIp'), ('srcContextRole', 'srcContextRole'), ('srcContextNetwork', 'srcContextNetwork'), ('srcScope', 'srcScope'), ('srcAssetScope', 'srcAssetScope'), ('sourceNetworkZone', 'sourceNetworkZone'), ('serviceId', 'serviceId'), ('port', 'port'), ('proto', 'proto'), ('serviceScope', 'serviceScope'), ('serviceKind', 'serviceKind'), ('windowId', 'windowId'), ('phase', 'phase'), ('label', 'label'), ('score', 'score'), ('flows', 'flows'), ('bytes', 'bytes')])}

  <h2 id="ips">IPs sospechosas</h2>
  <p>Una IP sospechosa se prioriza por relaciones anómalas, score máximo y diversidad de servicios afectados. Los roles, si existen, son metadatos explicativos.</p>
  {html_table(data['suspiciousIps'], [('ip', 'ip'), ('role', 'role'), ('network', 'network'), ('scope', 'scope'), ('assetScope', 'assetScope'), ('networkZone', 'networkZone'), ('anomalyCount', 'anomalyCount'), ('maxScore', 'maxScore'), ('uniqueServices', 'uniqueServices'), ('phases', 'phases'), ('labels', 'labels')])}

  <h2 id="servicios">Servicios afectados</h2>
  {html_table(data['affectedServices'], [('serviceId', 'serviceId'), ('serviceIp', 'serviceIp'), ('port', 'port'), ('proto', 'proto'), ('serviceScope', 'serviceScope'), ('serviceKind', 'serviceKind'), ('networkZone', 'networkZone'), ('anomalyCount', 'anomalyCount'), ('uniqueSources', 'uniqueSources'), ('maxScore', 'maxScore'), ('phases', 'phases'), ('labels', 'labels')])}

  <h2 id="timeline">Secuencia temporal de actividad anómala</h2>
  <p>La secuencia representa una reconstrucción temporal aproximada basada en ventanas con anomalías detectadas. No implica causalidad fuerte.</p>
  {html_table(data['attackTimeline'], [('windowId', 'windowId'), ('start', 'start'), ('end', 'end'), ('phase', 'phase'), ('anomalyCount', 'anomalyCount'), ('maxScore', 'maxScore'), ('meanScore', 'meanScore'), ('topSourceIps', 'topSourceIps'), ('topServices', 'topServices'), ('topLabels', 'topLabels')])}

  <h2 id="casos">Casos de anomalía</h2>
  {html_table(data['anomalyCases'], [('caseId', 'caseId'), ('title', 'title'), ('severity', 'severity'), ('srcIp', 'srcIp'), ('serviceId', 'serviceId'), ('windowId', 'windowId'), ('phase', 'phase'), ('label', 'label'), ('anomalyScore', 'anomalyScore')])}

  <h2 id="vistas">Vistas gráficas disponibles</h2>
  {html_table(data['visualGraphs'], [('graphId', 'graphId'), ('title', 'title'), ('description', 'description'), ('mode', 'mode'), ('period', 'period'), ('nodes', 'nodes'), ('relationships', 'relationships'), ('query', 'query')])}

  <h2 id="grafos-visual">Grafos visuales automáticos</h2>
  <p class="muted">SVGs generados desde la capa Viz* de Neo4j. Neo4j Browser queda como exploración interactiva opcional.</p>
  <div class="figure-grid">{html_visual_graph_figures(data)}</div>
  <h3>Queries Neo4j Browser de respaldo</h3>
  <pre>{html.escape(visual_queries)}</pre>

  <h2>Conclusiones automáticas</h2>
  <ul>{''.join(f'<li>{html.escape(item)}</li>' for item in build_conclusions(data))}</ul>

  <h2 id="limitaciones">Limitaciones</h2>
  <ul>
    <li>El baseline <code>edge_autoencoder_baseline</code> usa un autoencoder de aristas/features derivadas del grafo y no es una GNN real.</li>
    <li><code>pyg_gnn_v1</code> introduce una GNN real con PyTorch Geometric y message passing, pero su mejora no está garantizada y debe evaluarse experimentalmente.</li>
    <li>Las etiquetas, fases y roles se usan solo para evaluación y explicación.</li>
    <li>El scope de red separa activos propios, externos y especiales para interpretación; no participa en el entrenamiento.</li>
    <li>La detección depende del umbral de anomalía.</li>
    <li>La reconstrucción temporal es aproximada.</li>
    <li>El informe se basa en los datos ya importados en Neo4j.</li>
  </ul>
</body>
</html>
"""


def write_tables(data: dict) -> int:
    tables = [
        (
            TABLES_DIR / "top_anomalies.csv",
            data["topAnomalies"],
            ["srcIp", "srcContextRole", "srcContextNetwork", "srcScope", "srcAssetScope", "sourceNetworkZone", "serviceId", "serviceIp", "port", "proto", "serviceScope", "serviceKind", "windowId", "phase", "label", "score", "flows", "bytes", "packets"],
        ),
        (
            TABLES_DIR / "suspicious_ips.csv",
            data["suspiciousIps"],
            ["ip", "role", "network", "scope", "assetScope", "networkZone", "anomalyCount", "maxScore", "meanScore", "uniqueServices", "phases", "labels"],
        ),
        (
            TABLES_DIR / "affected_services.csv",
            data["affectedServices"],
            ["serviceId", "serviceIp", "port", "proto", "serviceScope", "serviceKind", "networkZone", "anomalyCount", "uniqueSources", "maxScore", "meanScore", "phases", "labels"],
        ),
        (
            TABLES_DIR / "attack_timeline.csv",
            data["attackTimeline"],
            ["windowId", "start", "end", "phase", "anomalyCount", "maxScore", "meanScore", "topSourceIps", "topServices", "topLabels"],
        ),
        (
            TABLES_DIR / "top_windows.csv",
            data["topWindows"],
            ["windowId", "start", "end", "anomalyCount", "maxScore", "meanScore", "uniqueSources", "uniqueServices", "phases", "labels"],
        ),
    ]
    for path, rows, columns in tables:
        write_csv(path, rows, columns)
    return len(tables)


def write_bar_svg(path: Path, title: str, rows: list[dict], label_key: str, value_key: str, limit: int = 10) -> bool:
    selected = [row for row in rows if as_float(row.get(value_key)) > 0][:limit]
    if not selected:
        return False
    width = 920
    row_height = 34
    left = 230
    top = 54
    max_value = max(as_float(row.get(value_key)) for row in selected) or 1
    height = top + len(selected) * row_height + 34
    bars = []
    for index, row in enumerate(selected):
        y = top + index * row_height
        value = as_float(row.get(value_key))
        bar_width = int((width - left - 120) * (value / max_value))
        label = clean_text(row.get(label_key), "sin_dato")[:36]
        bars.append(
            f'<text x="18" y="{y + 18}" font-size="13" fill="#102a43">{html.escape(label)}</text>'
            f'<rect x="{left}" y="{y}" width="{bar_width}" height="20" rx="3" fill="#2f80ed"/>'
            f'<text x="{left + bar_width + 8}" y="{y + 16}" font-size="12" fill="#334e68">{html.escape(str(value))}</text>'
        )
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">'
        f'<rect width="100%" height="100%" fill="#ffffff"/>'
        f'<text x="18" y="30" font-size="20" font-weight="700" fill="#102a43">{html.escape(title)}</text>'
        + "".join(bars)
        + "</svg>"
    )
    write_text(path, svg)
    return True


def write_figures(data: dict) -> dict:
    for legacy_name in ["top_enterprise_assets.svg", "top_enterprise_services.svg"]:
        legacy_path = FIGURES_DIR / legacy_name
        if legacy_path.exists():
            legacy_path.unlink()

    general_figures = []
    overview_rows = [
        {"label": "Scoreadas", "value": data["globalSummary"]["scoredRelationships"]},
        {"label": "Anómalas", "value": data["globalSummary"]["anomalyRelationships"]},
        {"label": "Ventanas anómalas", "value": data["globalSummary"]["anomalyWindows"]},
    ]
    external_surface_rows = [
        {"label": "IPs observadas", "value": data["networkScope"]["observedIps"]},
        {"label": "Activos protegidos", "value": data["networkScope"]["protectedEnterpriseAssets"]},
        {"label": "Activos conocidos", "value": data["networkScope"]["knownScenarioAssets"]},
        {"label": "Endpoints externos", "value": data["networkScope"]["externalObservedEndpoints"]},
        {"label": "Endpoints especiales", "value": data["networkScope"]["specialEndpoints"]},
        {"label": "Servicios observados", "value": data["serviceScope"]["observedServiceEndpoints"]},
        {"label": "Servicios candidatos", "value": data["serviceScope"]["candidateEnterpriseServices"]},
        {"label": "Puertos escaneados", "value": data["serviceScope"]["scannedPortEndpoints"]},
        {"label": "Servicios externos", "value": data["serviceScope"]["externalServiceEndpoints"]},
    ]
    figure_specs = [
        (
            FIGURES_DIR / "scope_overview.svg",
            "Resumen de alcance",
            "Separacion entre IPs observadas, activos protegidos/conocidos y endpoints externos/especiales.",
            external_surface_rows,
            "label",
            "value",
            8,
        ),
        (
            FIGURES_DIR / "anomaly_overview.svg",
            "Resumen de anomalías",
            "Comparación de relaciones scoreadas, relaciones anómalas y ventanas anómalas.",
            overview_rows,
            "label",
            "value",
            3,
        ),
        (
            FIGURES_DIR / "protected_assets.svg",
            "Top activos protegidos",
            "Activos protegidos o conocidos priorizados por actividad observada.",
            data["topology"]["protectedAssets"] or data["topology"]["topDevices"],
            "ip",
            "observedRelationships",
            10,
        ),
        (
            FIGURES_DIR / "candidate_enterprise_services.svg",
            "Top servicios candidatos",
            "Endpoints candidatos a servicio real priorizados por actividad observada.",
            data["topology"]["candidateEnterpriseServices"],
            "serviceId",
            "observedRelationships",
            10,
        ),
        (
            FIGURES_DIR / "scanned_ports_summary.svg",
            "Puertos posiblemente escaneados",
            "Resumen por IP objetivo de endpoints marcados como puertos posiblemente escaneados.",
            data["topology"]["scannedPorts"],
            "serviceIp",
            "scannedPortEndpoints",
            10,
        ),
        (
            FIGURES_DIR / "external_surface_summary.svg",
            "Resumen de superficie observada",
            "Superficie externa observada y endpoints de servicio externos.",
            external_surface_rows,
            "label",
            "value",
            8,
        ),
        (
            FIGURES_DIR / "top_suspicious_ips.svg",
            "Top IPs sospechosas",
            "IPs observadas priorizadas por número de relaciones anómalas; la tabla indica su scope.",
            data["suspiciousIps"],
            "ip",
            "anomalyCount",
            10,
        ),
        (
            FIGURES_DIR / "top_affected_services.svg",
            "Top servicios afectados",
            "Endpoints de servicio observados priorizados por anomalías; la tabla indica si son empresariales o externos.",
            data["affectedServices"],
            "serviceId",
            "anomalyCount",
            10,
        ),
    ]
    for path, title, description, rows, label_key, value_key, limit in figure_specs:
        exists = write_bar_svg(path, title, rows, label_key, value_key, limit)
        if exists:
            general_figures.append(
                {
                    "title": title,
                    "description": description,
                    "path": str(path),
                    "relativePath": relative_figure_path(path),
                    "exists": path.exists() and path.stat().st_size > 0,
                }
            )

    readme = [
        "# Figuras generadas",
        "",
        "Estas figuras son SVG simples generadas con Python estándar, sin dependencias externas.",
        "",
    ]
    if general_figures:
        readme.append("## Figuras generales")
        readme.append("")
        for figure in general_figures:
            readme.append(f"- `{Path(figure['path']).name}`: {figure['description']}")
    visual_graphs = [graph for graph in data.get("visualGraphs", []) if graph.get("svgExists")]
    if visual_graphs:
        readme.extend(["", "## Figuras VizGraph", ""])
        for graph in visual_graphs:
            readme.append(f"- `{Path(graph['svgPath']).name}`: {display(graph.get('title'), graph.get('graphId'))}.")
    if not general_figures and not visual_graphs:
        readme.append("No hubo datos suficientes para generar figuras.")
    write_text(FIGURES_DIR / "README.md", "\n".join(readme) + "\n")

    visual_paths = [graph["svgPath"] for graph in visual_graphs]
    internal_visual_paths = [
        graph["svgPath"]
        for graph in visual_graphs
        if clean_text(graph.get("graphId")).startswith("viz_internal_")
    ]
    scenario_visual_paths = [
        graph["svgPath"]
        for graph in visual_graphs
        if clean_text(graph.get("graphId")).startswith("viz_scenario_")
    ]
    general_paths = [figure["path"] for figure in general_figures]
    data["generalFigures"] = general_figures
    data["figureSummary"] = {
        "generalFiguresGenerated": len(general_figures),
        "visualGraphFiguresGenerated": len(visual_paths),
        "internalCommunicationMapFiguresGenerated": len(internal_visual_paths),
        "scenarioCommunicationMapFiguresGenerated": len(scenario_visual_paths),
        "figuresGenerated": len(general_figures) + len(visual_paths),
        "figurePaths": general_paths + visual_paths,
        "visualGraphFigurePaths": visual_paths,
        "internalCommunicationMapFigurePaths": internal_visual_paths,
        "scenarioCommunicationMapFigurePaths": scenario_visual_paths,
    }
    return data["figureSummary"]


def file_contains(path: Path, patterns: list[str]) -> bool:
    if not path.exists():
        return False
    text = path.read_text(encoding="utf-8", errors="ignore")
    return all(pattern in text for pattern in patterns)


def validate_report_outputs(data: dict, include_html: bool, include_markdown: bool) -> dict:
    required = [DATA_JSON, SUMMARY_JSON]
    if include_html:
        required.append(REPORT_HTML)
        required.append(REPORT_EXECUTIVE_HTML)
    if include_markdown:
        required.append(REPORT_MD)
    missing = [str(path) for path in required if not path.exists() or path.stat().st_size <= 0]
    if missing:
        raise RuntimeError(f"Faltan artefactos del informe o estan vacios: {missing}")

    figure_summary = data.get("figureSummary", {})
    figures_generated = as_int(figure_summary.get("figuresGenerated"))
    html_embeds = True
    markdown_links = True
    if figures_generated > 0:
        if include_html:
            html_embeds = file_contains(REPORT_HTML, ["figures/"])
        if include_markdown:
            markdown_links = file_contains(REPORT_MD, ["figures/"])
        if not html_embeds:
            raise RuntimeError("report.html no referencia ni incrusta figuras generadas.")
        if not markdown_links:
            raise RuntimeError("report.md no enlaza figuras generadas.")

    visual_graphs = data.get("visualGraphs", [])
    visual_count = len(visual_graphs)
    visual_figures = as_int(figure_summary.get("visualGraphFiguresGenerated"))
    interactive_summary = data.get("interactiveSummary", {})
    if visual_count > 0:
        if visual_figures <= 0:
            raise RuntimeError("Hay VizGraph disponibles pero no se generaron SVGs visuales.")
        if not interactive_summary.get("interactiveReportGenerated"):
            raise RuntimeError("Hay VizGraph disponibles pero no se genero report_interactive.html.")
        if as_int(interactive_summary.get("interactiveGraphsGenerated")) <= 0:
            raise RuntimeError("Hay VizGraph disponibles pero no se generaron JSONs interactivos.")
        for graph in visual_graphs:
            if not graph.get("svgExists"):
                raise RuntimeError(f"No se genero SVG para VizGraph {graph.get('graphId')}.")
            if not graph.get("interactiveJsonExists"):
                raise RuntimeError(f"No se genero JSON interactivo para VizGraph {graph.get('graphId')}.")
            if include_html and not file_contains(REPORT_HTML, [clean_text(graph.get("graphId"))]):
                raise RuntimeError(f"report.html no contiene el graphId {graph.get('graphId')}.")
            if include_markdown and not file_contains(REPORT_MD, [clean_text(graph.get("relativeSvgPath"))]):
                raise RuntimeError(f"report.md no enlaza {graph.get('relativeSvgPath')}.")
        if not file_contains(REPORT_INTERACTIVE_HTML, ["graph-selector", "zoom", "pan", "properties"]):
            raise RuntimeError("report_interactive.html no contiene controles interactivos esperados.")
    internal_maps = data.get("internalCommunicationMaps", {})
    if as_int(internal_maps.get("internalCommunicationMapsGenerated")) > 0:
        if as_int(figure_summary.get("internalCommunicationMapFiguresGenerated")) <= 0:
            raise RuntimeError("Hay mapas internos VizGraph pero no se generaron SVGs de comunicaciones internas.")
        if as_int(interactive_summary.get("internalCommunicationInteractiveGraphsGenerated")) <= 0:
            raise RuntimeError("Hay mapas internos VizGraph pero no se generaron JSONs interactivos internos.")
        if include_html and not file_contains(REPORT_HTML, ["Mapa de comunicaciones internas", "viz_internal_"]):
            raise RuntimeError("report.html no contiene la seccion de mapas internos.")
        if include_markdown and not file_contains(REPORT_MD, ["Mapa de comunicaciones internas", "internal_"]):
            raise RuntimeError("report.md no contiene enlaces a mapas internos.")
    scenario_maps = data.get("scenarioCommunicationMaps", {})
    if as_int(scenario_maps.get("scenarioCommunicationMapsGenerated")) > 0:
        if as_int(figure_summary.get("scenarioCommunicationMapFiguresGenerated")) <= 0:
            raise RuntimeError("Hay mapas scenario VizGraph pero no se generaron SVGs de escenario.")
        if as_int(interactive_summary.get("scenarioCommunicationInteractiveGraphsGenerated")) <= 0:
            raise RuntimeError("Hay mapas scenario VizGraph pero no se generaron JSONs interactivos de escenario.")
        if include_html and not file_contains(REPORT_HTML, ["Mapa del escenario completo", "viz_scenario_"]):
            raise RuntimeError("report.html no contiene la seccion de mapas scenario.")
        if include_markdown and not file_contains(REPORT_MD, ["Mapa del escenario completo", "scenario_"]):
            raise RuntimeError("report.md no contiene enlaces a mapas scenario.")
    if data.get("modelComparison", {}).get("available"):
        if include_html and not file_contains(REPORT_HTML, ["Comparativa de modelos", "pyg_gnn_v1", "pyg_gnn_v2", "edge_attr"]):
            raise RuntimeError("report.html no contiene la comparativa baseline/v1/v2.")
        if include_markdown and not file_contains(REPORT_MD, ["Comparativa de modelos", "pyg_gnn_v1", "pyg_gnn_v2", "edge_attr"]):
            raise RuntimeError("report.md no contiene la comparativa baseline/v1/v2.")
        if not file_contains(REPORT_INTERACTIVE_HTML, ["Comparativa de modelos", "pyg_gnn_v2", "edge_attr"]):
            raise RuntimeError("report_interactive.html no contiene la comparativa baseline/v1/v2.")
    if include_html:
        if not file_contains(REPORT_EXECUTIVE_HTML, ["Informe de comunicaciones reales", "bytes &gt; 0", "pyg_gnn_v2"]):
            raise RuntimeError("informe.html no contiene las secciones esperadas de comunicaciones reales.")
        if not file_contains(REPORT_EXECUTIVE_HTML, ["inf-selector", "subnet-filter", "inf-only-anom"]):
            raise RuntimeError("informe.html no contiene el visor interactivo con filtros.")
        if not file_contains(REPORT_EXECUTIVE_HTML, ["flujos en relaciones marcadas como anómalas"]):
            raise RuntimeError("informe.html no contiene la linea temporal por flujos anomalos.")
        confirmed = data.get("confirmedCommunicationsReport", {})
        if confirmed.get("available") and not file_contains(REPORT_EXECUTIVE_HTML, ["Comunicaciones reales entre subredes conocidas", "Relaciones marcadas como anómalas por GNN v2"]):
            raise RuntimeError("informe.html no contiene los grafos/tablas esperados de comunicaciones confirmadas.")
    return {
        "htmlEmbedsFigures": html_embeds,
        "markdownLinksFigures": markdown_links,
    }


def build_summary(data: dict, tables_generated: int, validation_flags: dict, elapsed: float) -> dict:
    global_summary = data["globalSummary"]
    figure_summary = data.get("figureSummary", {})
    interactive_summary = data.get("interactiveSummary", {})
    model_comparison = data.get("modelComparison", {})
    internal_maps = data.get("internalCommunicationMaps", {})
    scenario_maps = data.get("scenarioCommunicationMaps", {})
    return {
        "status": "ok",
        "generatedAt": data["generatedAt"],
        "outputDir": str(OUTPUT_DIR),
        "reportMarkdown": str(REPORT_MD),
        "reportHtml": str(REPORT_HTML),
        "informeHtml": str(REPORT_EXECUTIVE_HTML),
        "informeHtmlGenerated": REPORT_EXECUTIVE_HTML.exists() and REPORT_EXECUTIVE_HTML.stat().st_size > 0,
        "informeInteractiveViewer": file_contains(REPORT_EXECUTIVE_HTML, ["inf-selector", "subnet-filter", "inf-only-anom"]),
        "informeNeo4jLiveQueryPanel": False,
        "timelineUsesAnomalyFlows": file_contains(REPORT_EXECUTIVE_HTML, ["flujos en relaciones marcadas como anómalas"]),
        "datasetAuthorLabelsHiddenInInforme": file_contains(REPORT_EXECUTIVE_HTML, ["roles y redes proceden solo de", "entorno_empresa.yaml"]),
        "reportInteractiveHtml": interactive_summary.get("reportInteractiveHtml", str(REPORT_INTERACTIVE_HTML)),
        "summaryJson": str(SUMMARY_JSON),
        "dataJson": str(DATA_JSON),
        "tablesGenerated": tables_generated,
        "figuresGenerated": figure_summary.get("figuresGenerated", 0),
        "generalFiguresGenerated": figure_summary.get("generalFiguresGenerated", 0),
        "visualGraphFiguresGenerated": figure_summary.get("visualGraphFiguresGenerated", 0),
        "internalCommunicationMapFiguresGenerated": figure_summary.get("internalCommunicationMapFiguresGenerated", 0),
        "scenarioCommunicationMapFiguresGenerated": figure_summary.get("scenarioCommunicationMapFiguresGenerated", 0),
        "htmlEmbedsFigures": validation_flags.get("htmlEmbedsFigures", False),
        "markdownLinksFigures": validation_flags.get("markdownLinksFigures", False),
        "figurePaths": figure_summary.get("figurePaths", []),
        "visualGraphFigurePaths": figure_summary.get("visualGraphFigurePaths", []),
        "internalCommunicationMapFigurePaths": figure_summary.get("internalCommunicationMapFigurePaths", []),
        "scenarioCommunicationMapFigurePaths": figure_summary.get("scenarioCommunicationMapFigurePaths", []),
        "interactiveGraphsGenerated": interactive_summary.get("interactiveGraphsGenerated", 0),
        "internalCommunicationInteractiveGraphsGenerated": interactive_summary.get("internalCommunicationInteractiveGraphsGenerated", 0),
        "scenarioCommunicationInteractiveGraphsGenerated": interactive_summary.get("scenarioCommunicationInteractiveGraphsGenerated", 0),
        "interactiveGraphPaths": interactive_summary.get("interactiveGraphPaths", []),
        "interactiveReportGenerated": interactive_summary.get("interactiveReportGenerated", False),
        "internalCommunicationMapsGenerated": internal_maps.get("internalCommunicationMapsGenerated", 0),
        "internalEmployeeDeviceCount": internal_maps.get("internalEmployeeDeviceCount", 0),
        "internalAttackerDeviceCount": internal_maps.get("internalAttackerDeviceCount", 0),
        "noExternalDevicesInInternalMaps": internal_maps.get("noExternalDevicesInInternalMaps"),
        "noExternalServicesInInternalMaps": internal_maps.get("noExternalServicesInInternalMaps"),
        "onlyDeviceToServiceRelationships": internal_maps.get("onlyDeviceToServiceRelationships"),
        "scenarioCommunicationMapsGenerated": scenario_maps.get("scenarioCommunicationMapsGenerated", 0),
        "knownScenarioIpsCount": scenario_maps.get("knownScenarioIpsCount", 0),
        "attackerIp": scenario_maps.get("attackerIp"),
        "attackerIncludedInScenarioMaps": scenario_maps.get("attackerIncludedInScenarioMaps"),
        "scenarioMapsOnlyKnownScenarioIps": scenario_maps.get("scenarioMapsOnlyKnownScenarioIps"),
        "scenarioMapsNoMassExternalIps": scenario_maps.get("scenarioMapsNoMassExternalIps"),
        "scenarioMapsDeviceToServiceOnly": scenario_maps.get("scenarioMapsDeviceToServiceOnly"),
        "bestScenarioAttackMap": "viz_scenario_attacker_during_attack" if scenario_maps.get("attackerIncludedInScenarioMaps") else "",
        "scenarioAttackerTopRelationships": scenario_maps.get("attackerTopRelationships", []),
        "confirmedCommunicationEdges": data.get("confirmedCommunicationsReport", {}).get("confirmedEdgesCandidateCount", 0),
        "confirmedCommunicationSourceIps": len(data.get("confirmedCommunicationsReport", {}).get("sourceIps", [])),
        "confirmedCommunicationGraphs": len(data.get("confirmedCommunicationsReport", {}).get("graphs", [])),
        "confirmedCommunicationAnomalyEdges": len(data.get("confirmedCommunicationsReport", {}).get("pygV2AnomalyEdgesTable", [])),
        "confirmedCommunicationSubnetGroups": data.get("confirmedCommunicationsReport", {}).get("subnetGroups", []),
        "observedIps": global_summary["observedIps"],
        "enterpriseAssets": global_summary["enterpriseAssets"],
        "protectedEnterpriseAssets": global_summary["protectedEnterpriseAssets"],
        "knownScenarioAssets": global_summary["knownScenarioAssets"],
        "externalEndpoints": global_summary["externalEndpoints"],
        "externalObservedEndpoints": global_summary["externalObservedEndpoints"],
        "specialEndpoints": global_summary["specialEndpoints"],
        "unknownObservedEndpoints": global_summary["unknownObservedEndpoints"],
        "privateObserved": global_summary["privateObserved"],
        "unknownObserved": global_summary["unknownObserved"],
        "observedServiceEndpoints": global_summary["observedServiceEndpoints"],
        "enterpriseServices": global_summary["enterpriseServices"],
        "enterpriseServiceEndpointsObserved": global_summary["enterpriseServiceEndpointsObserved"],
        "candidateEnterpriseServices": global_summary["candidateEnterpriseServices"],
        "scannedPortEndpoints": global_summary["scannedPortEndpoints"],
        "externalServiceEndpoints": global_summary["externalServiceEndpoints"],
        "externalServices": global_summary["externalServices"],
        "specialServiceEndpoints": global_summary["specialServiceEndpoints"],
        "specialServices": global_summary["specialServices"],
        "unknownServiceEndpoints": global_summary["unknownServiceEndpoints"],
        "unknownServices": global_summary["unknownServices"],
        "activeModelType": global_summary.get("activeModelType", model_comparison.get("activeModelType")),
        "baselineScoredRelationships": global_summary.get("baselineScoredRelationships"),
        "pygScoredRelationships": global_summary.get("pygScoredRelationships"),
        "pygV1ScoredRelationships": global_summary.get("pygV1ScoredRelationships"),
        "pygV2ScoredRelationships": global_summary.get("pygV2ScoredRelationships"),
        "baselineMetrics": model_comparison.get("baselineMetrics"),
        "pygGnnMetrics": model_comparison.get("pygGnnMetrics"),
        "pygGnnV1Metrics": model_comparison.get("pygGnnV1Metrics"),
        "pygGnnV2Metrics": model_comparison.get("pygGnnV2Metrics"),
        "modelComparisonAvailable": model_comparison.get("available", False),
        "bestModelByF1": model_comparison.get("bestModelByF1"),
        "bestModelByRecall": model_comparison.get("bestModelByRecall"),
        "bestModelByPrecision": model_comparison.get("bestModelByPrecision"),
        "usesPytorchGeometric": model_comparison.get("usesPytorchGeometric", False),
        "usesMessagePassing": model_comparison.get("usesMessagePassing", False),
        "usesEdgeAttrInMessagePassing": model_comparison.get("usesEdgeAttrInMessagePassing", False),
        "scoredRelationships": global_summary["scoredRelationships"],
        "anomalyRelationships": global_summary["anomalyRelationships"],
        "anomalyWindows": global_summary["anomalyWindows"],
        "suspiciousIps": len(data["suspiciousIps"]),
        "affectedServices": len(data["affectedServices"]),
        "visualGraphs": len(data["visualGraphs"]),
        "elapsedSeconds": round(elapsed, 3),
        "validation": VALIDATION,
    }


def generate_report(
    top_n: int,
    include_html: bool,
    include_markdown: bool,
    include_tables: bool,
    include_visual_graphs: bool,
    include_internal_communication_maps: bool = True,
    include_scenario_communication_maps: bool = True,
) -> dict:
    start = time.time()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    TABLES_DIR.mkdir(parents=True, exist_ok=True)
    FIGURES_DIR.mkdir(parents=True, exist_ok=True)
    INTERACTIVE_GRAPHS_DIR.mkdir(parents=True, exist_ok=True)

    with get_neo4j_driver() as driver:
        with driver.session() as session:
            data = build_report_data(
                session,
                top_n=top_n,
                include_visual_graphs=include_visual_graphs,
                include_internal_communication_maps=include_internal_communication_maps,
                include_scenario_communication_maps=include_scenario_communication_maps,
            )
            if include_visual_graphs:
                generate_viz_graph_svgs(session, data)
                generate_interactive_graphs(session, data)
            else:
                data["visualGraphs"] = []
                data["interactiveSummary"] = {
                    "reportInteractiveHtml": str(REPORT_INTERACTIVE_HTML),
                    "interactiveGraphsGenerated": 0,
                    "interactiveGraphPaths": [],
                    "interactiveReportGenerated": False,
                }

    tables_generated = write_tables(data) if include_tables else 0
    write_figures(data)
    if include_markdown:
        write_text(REPORT_MD, build_markdown(data))
    if include_html:
        write_text(REPORT_HTML, build_html(data))
        write_text(REPORT_EXECUTIVE_HTML, build_informe_html(data))

    write_json(DATA_JSON, data)
    validation_flags = {
        "htmlEmbedsFigures": False,
        "markdownLinksFigures": False,
    }
    summary = build_summary(data, tables_generated, validation_flags, elapsed=time.time() - start)
    write_json(SUMMARY_JSON, summary)
    validation_flags = validate_report_outputs(data, include_html=include_html, include_markdown=include_markdown)
    summary = build_summary(data, tables_generated, validation_flags, elapsed=time.time() - start)
    write_json(SUMMARY_JSON, summary)
    return summary


def parse_args():
    parser = argparse.ArgumentParser(description="Genera un informe automatico de analisis desde Neo4j.")
    parser.add_argument("--top-n", type=int, default=25)
    parser.add_argument("--skip-html", dest="include_html", action="store_false", default=True)
    parser.add_argument("--skip-markdown", dest="include_markdown", action="store_false", default=True)
    parser.add_argument("--skip-tables", dest="include_tables", action="store_false", default=True)
    parser.add_argument("--skip-visual-graphs", dest="include_visual_graphs", action="store_false", default=True)
    parser.add_argument("--include-internal-communication-maps", dest="include_internal_communication_maps", action="store_true", default=True)
    parser.add_argument("--skip-internal-communication-maps", dest="include_internal_communication_maps", action="store_false")
    parser.add_argument("--include-scenario-communication-maps", dest="include_scenario_communication_maps", action="store_true", default=True)
    parser.add_argument("--skip-scenario-communication-maps", dest="include_scenario_communication_maps", action="store_false")
    return parser.parse_args()


def main():
    args = parse_args()
    summary = generate_report(
        top_n=args.top_n,
        include_html=args.include_html,
        include_markdown=args.include_markdown,
        include_tables=args.include_tables,
        include_visual_graphs=args.include_visual_graphs,
        include_internal_communication_maps=args.include_internal_communication_maps,
        include_scenario_communication_maps=args.include_scenario_communication_maps,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
