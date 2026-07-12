from argparse import ArgumentParser
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import re
import time

from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[3]
OUTPUT_DIR = ROOT / "data" / "analysis" / "graph_views"

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")

MODEL_VERSION = "pyg_gnn_v1"
VALIDATION = "GRAPH VIEWS OK"
VISUAL_GRAPHS_VALIDATION = "VISUAL GRAPHS OK"

SUMMARY_JSON = OUTPUT_DIR / "graph_views_summary.json"
TOPOLOGY_JSON = OUTPUT_DIR / "topology_overview.json"
TOP_SUBGRAPHS_JSON = OUTPUT_DIR / "top_anomaly_subgraphs.json"
ATTACK_SEQUENCE_JSON = OUTPUT_DIR / "attack_sequence.json"
SUSPICIOUS_IPS_JSON = OUTPUT_DIR / "suspicious_ip_profiles.json"
AFFECTED_SERVICES_JSON = OUTPUT_DIR / "affected_services.json"
ANOMALY_CASES_JSON = OUTPUT_DIR / "anomaly_cases.json"
DEMO_QUERIES_CYPHER = OUTPUT_DIR / "neo4j_demo_queries.cypher"
VISUAL_QUERIES_CYPHER = OUTPUT_DIR / "neo4j_visual_queries.cypher"
INTERNAL_MAPS_SUMMARY_JSON = OUTPUT_DIR / "internal_communication_maps_summary.json"
SCENARIO_MAPS_SUMMARY_JSON = OUTPUT_DIR / "scenario_communication_maps_summary.json"
INTERNAL_MAP_FILES = {
    "viz_internal_employees_before_attack": OUTPUT_DIR / "internal_employees_before_attack.json",
    "viz_internal_employees_during_attack": OUTPUT_DIR / "internal_employees_during_attack.json",
    "viz_internal_employees_full_dataset": OUTPUT_DIR / "internal_employees_full_dataset.json",
    "viz_internal_enterprise_before_attack": OUTPUT_DIR / "internal_enterprise_before_attack.json",
    "viz_internal_enterprise_during_attack": OUTPUT_DIR / "internal_enterprise_during_attack.json",
    "viz_internal_enterprise_full_dataset": OUTPUT_DIR / "internal_enterprise_full_dataset.json",
}
SCENARIO_MAP_FILES = {
    "viz_scenario_known_before_attack": OUTPUT_DIR / "scenario_known_before_attack.json",
    "viz_scenario_known_during_attack": OUTPUT_DIR / "scenario_known_during_attack.json",
    "viz_scenario_known_full_dataset": OUTPUT_DIR / "scenario_known_full_dataset.json",
    "viz_scenario_attacker_during_attack": OUTPUT_DIR / "scenario_attacker_during_attack.json",
    "viz_scenario_attack_path_summary": OUTPUT_DIR / "scenario_attack_path_summary.json",
    "viz_scenario_scans_and_new_services": OUTPUT_DIR / "scenario_scans_and_new_services.json",
}

ATTACKER_IP = "192.168.130.77"

KNOWN_SCENARIO_ASSETS = {
    "10.35.32.164": {"role": "internal_employee_0", "network": "intranet"},
    "10.35.33.144": {"role": "internal_employee_1", "network": "intranet"},
    "10.35.35.118": {"role": "internal_employee_2", "network": "intranet"},
    "10.35.35.202": {"role": "internal_employee_3", "network": "intranet"},
    "10.35.33.116": {"role": "internal_employee_4", "network": "intranet"},
    "10.35.33.111": {"role": "internal_share", "network": "intranet"},
    "10.35.35.206": {"role": "intranet_server", "network": "intranet"},
    "10.35.35.204": {"role": "monitoring", "network": "intranet"},
    "172.17.130.196": {"role": "vpn", "network": "dmz"},
    "172.17.130.37": {"role": "webserver", "network": "dmz"},
    "172.17.131.81": {"role": "mail", "network": "dmz"},
    "172.17.129.140": {"role": "cloud_share", "network": "dmz"},
    "10.35.32.1": {"role": "inet-firewall", "network": "firewall"},
    "172.17.128.1": {"role": "inet-firewall", "network": "firewall"},
    "192.168.128.4": {"role": "inet-firewall", "network": "firewall"},
    "192.168.130.77": {"role": "attacker_0", "network": "internet"},
    "192.168.255.254": {"role": "inet-dns", "network": "internet"},
    "192.168.130.84": {"role": "remote_employee_0", "network": "internet"},
    "192.168.128.107": {"role": "remote_employee_1", "network": "internet"},
    "192.168.129.254": {"role": "remote_employee_2", "network": "internet"},
    "192.168.128.152": {"role": "remote_employee_3", "network": "internet"},
    "192.168.131.118": {"role": "ext_user_0", "network": "internet"},
    "192.168.129.209": {"role": "ext_user_1", "network": "internet"},
    "192.168.130.110": {"role": "ext_user_2", "network": "internet"},
    "192.168.131.234": {"role": "ext_user_3", "network": "internet"},
    "192.168.131.15": {"role": "ext_user_4", "network": "internet"},
    "192.168.131.165": {"role": "ext_user_5", "network": "internet"},
    "192.168.131.156": {"role": "ext_user_6", "network": "internet"},
    "192.168.128.195": {"role": "taylorcruz_mail", "network": "internet"},
    "192.168.128.170": {"role": "jonesmorgan_mail", "network": "internet"},
    "192.168.129.212": {"role": "miller_mail", "network": "internet"},
    "192.168.131.228": {"role": "whittaker_mail", "network": "internet"},
}

NETWORK_COLORS = {
    "attacker": "#E53935",
    "intranet": "#FFD84A",
    "dmz": "#AB47BC",
    "firewall": "#FB8C00",
    "internet": "#90A4AE",
    "unknown": "#B0BEC5",
}

INTERNAL_MAP_SPECS = [
    {
        "graphId": "viz_internal_employees_before_attack",
        "mode": "employees",
        "period": "before_attack",
        "title": "Empleados internos antes del ataque",
        "description": "Mapa bipartito agregado de empleados internos consumiendo servicios internos antes del ataque conocido.",
    },
    {
        "graphId": "viz_internal_employees_during_attack",
        "mode": "employees",
        "period": "during_attack",
        "title": "Empleados internos durante el ataque",
        "description": "Mapa bipartito agregado de empleados internos consumiendo servicios internos durante ventanas o relaciones de ataque.",
    },
    {
        "graphId": "viz_internal_employees_full_dataset",
        "mode": "employees",
        "period": "full_dataset",
        "title": "Empleados internos - dataset completo",
        "description": "Mapa bipartito agregado de empleados internos consumiendo servicios internos en todo el dataset.",
    },
    {
        "graphId": "viz_internal_enterprise_before_attack",
        "mode": "enterprise",
        "period": "before_attack",
        "title": "Red interna completa antes del ataque",
        "description": "Mapa bipartito agregado de activos internos consumiendo servicios internos antes del ataque conocido.",
    },
    {
        "graphId": "viz_internal_enterprise_during_attack",
        "mode": "enterprise",
        "period": "during_attack",
        "title": "Red interna completa durante el ataque",
        "description": "Mapa bipartito agregado de activos internos consumiendo servicios internos durante ventanas o relaciones de ataque.",
    },
    {
        "graphId": "viz_internal_enterprise_full_dataset",
        "mode": "enterprise",
        "period": "full_dataset",
        "title": "Red interna completa - dataset completo",
        "description": "Mapa bipartito agregado de activos internos consumiendo servicios internos en todo el dataset.",
    },
]

SCENARIO_MAP_SPECS = [
    {
        "graphId": "viz_scenario_known_before_attack",
        "mode": "scenario",
        "period": "before_attack",
        "selector": "known",
        "title": "Escenario conocido antes del ataque",
        "description": "Comunicaciones agregadas entre IPs conocidas del escenario antes del primer ataque conocido.",
    },
    {
        "graphId": "viz_scenario_known_during_attack",
        "mode": "scenario",
        "period": "during_attack",
        "selector": "known",
        "title": "Escenario conocido durante el ataque",
        "description": "Comunicaciones agregadas entre IPs conocidas del escenario durante ventanas o relaciones de ataque.",
    },
    {
        "graphId": "viz_scenario_known_full_dataset",
        "mode": "scenario",
        "period": "full_dataset",
        "selector": "known",
        "title": "Escenario conocido - dataset completo",
        "description": "Vista agregada del escenario conocido completo, filtrada a la allowlist del laboratorio.",
    },
    {
        "graphId": "viz_scenario_attacker_during_attack",
        "mode": "scenario",
        "period": "attacker_focus",
        "selector": "attacker",
        "title": "Foco atacante durante el ataque",
        "description": "Relaciones agregadas donde participa la IP atacante conocida durante actividad de ataque.",
    },
    {
        "graphId": "viz_scenario_attack_path_summary",
        "mode": "scenario",
        "period": "attack_path",
        "selector": "attack_path",
        "title": "Resumen visual de ruta de ataque observada",
        "description": "Subconjunto de enlaces observados entre roles clave del escenario. No implica causalidad fuerte.",
    },
    {
        "graphId": "viz_scenario_scans_and_new_services",
        "mode": "scenario",
        "period": "scans",
        "selector": "scans",
        "title": "Escaneos y servicios nuevos durante el ataque",
        "description": "Relaciones nuevas, escaneos y actividad de bajo o cero bytes entre IPs conocidas del escenario.",
    },
]


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def write_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def file_info(path):
    return {
        "path": str(path),
        "exists": path.exists(),
        "size_bytes": path.stat().st_size if path.exists() else 0,
    }


def run_query(session, query, parameters=None):
    result = session.run(query, parameters or {})
    return [record.data() for record in result]


def neo4j_auth():
    if not NEO4J_PASSWORD:
        raise RuntimeError("Falta la variable de entorno NEO4J_PASSWORD para conectar con Neo4j.")
    return NEO4J_USER, NEO4J_PASSWORD


def clean_text(value, default="unknown"):
    if value is None:
        return default
    text = str(value).strip()
    return text if text else default


def as_float(value, default=0.0):
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def as_int(value, default=0):
    try:
        if value is None:
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize_id(value):
    text = clean_text(value, "unknown").lower()
    text = re.sub(r"[^a-z0-9]+", "_", text)
    return text.strip("_") or "unknown"


def human_bytes(value):
    number = as_float(value)
    units = ["B", "KB", "MB", "GB", "TB"]
    for unit in units:
        if abs(number) < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(number)} {unit}"
            return f"{number:.2f} {unit}"
        number /= 1024
    return f"{as_float(value):.2f} B"


def known_scenario_ips():
    return sorted(KNOWN_SCENARIO_ASSETS.keys())


def scenario_asset(ip):
    return KNOWN_SCENARIO_ASSETS.get(clean_text(ip, ""), {})


def scenario_role(ip, fallback="unknown"):
    return clean_text(scenario_asset(ip).get("role"), fallback)


def scenario_network(ip, fallback="unknown"):
    return clean_text(scenario_asset(ip).get("network"), fallback)


def scenario_color(ip=None, network=None, is_attacker=False):
    if is_attacker or clean_text(ip, "") == ATTACKER_IP:
        return NETWORK_COLORS["attacker"]
    return NETWORK_COLORS.get(clean_text(network, "unknown").lower(), NETWORK_COLORS["unknown"])


def service_endpoint_label(ip, port, proto):
    return f"{clean_text(ip)}:{as_int(port)}/{clean_text(proto)}"


def phase_values(value):
    if not isinstance(value, list):
        return []
    return [
        clean_text(item, "")
        for item in value
        if clean_text(item, "").lower() not in {"", "unknown", "none"}
    ]


def has_scan_phase(row):
    needles = ("scan", "dirb", "wpscan", "recon", "discovery")
    phases = " ".join(phase_values(row.get("phases"))).lower()
    labels = " ".join(phase_values(row.get("labels"))).lower()
    return any(needle in phases or needle in labels for needle in needles)


def scenario_edge_caption(row):
    total_bytes = as_int(row.get("totalBytes"))
    flows = as_int(row.get("flows"))
    if total_bytes > 0:
        return human_bytes(total_bytes)
    if has_scan_phase(row) and flows > 0:
        return f"scan / {flows} flows"
    if flows > 0:
        return f"{flows} flows"
    return "0 B"


def top_counter(counter, limit=10):
    return [
        {"value": value, "count": int(count)}
        for value, count in counter.most_common(limit)
    ]


def score_severity(score):
    value = as_float(score)
    if value >= 1000:
        return "critical"
    if value >= 100:
        return "high"
    if value >= 10:
        return "medium"
    return "low"


def sort_key_time(value):
    text = clean_text(value, "")
    return text


def get_global_summary(session):
    query = """
    MATCH ()-[r:OBSERVED_IN_WINDOW]->()
    WITH
      count(r) AS totalObservedRelationships,
      sum(CASE WHEN r.gnnReconstructionError IS NOT NULL THEN 1 ELSE 0 END) AS scoredRelationships,
      sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelationships,
      collect(DISTINCT coalesce(r.gnnModelType, r.gnnModelVersion, 'unknown')) AS activeModelTypes,
      sum(CASE WHEN r.baselineAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS baselineScoredRelationships,
      sum(CASE WHEN r.pygGnnAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygScoredRelationships,
      sum(CASE WHEN r.pygGnnAnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygV1ScoredRelationships,
      sum(CASE WHEN r.pygGnnV2AnomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS pygV2ScoredRelationships,
      max(r.gnnAnomalyScore) AS maxAnomalyScore,
      avg(r.gnnAnomalyScore) AS meanAnomalyScore
    MATCH (w:TimeWindow)
    WITH
      totalObservedRelationships,
      scoredRelationships,
      anomalyRelationships,
      activeModelTypes,
      baselineScoredRelationships,
      pygScoredRelationships,
      pygV1ScoredRelationships,
      pygV2ScoredRelationships,
      maxAnomalyScore,
      meanAnomalyScore,
      count(w) AS totalWindows,
      sum(CASE WHEN w.gnnScoredRelationships IS NOT NULL THEN 1 ELSE 0 END) AS scoredWindows,
      sum(CASE WHEN coalesce(w.gnnHasAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyWindows
    RETURN
      totalObservedRelationships,
      scoredRelationships,
      anomalyRelationships,
      activeModelTypes,
      baselineScoredRelationships,
      pygScoredRelationships,
      pygV1ScoredRelationships,
      pygV2ScoredRelationships,
      totalWindows,
      scoredWindows,
      anomalyWindows,
      maxAnomalyScore,
      meanAnomalyScore
    """
    rows = run_query(session, query)
    if not rows:
        raise RuntimeError("Neo4j no devolvio resumen global de scores GNN.")

    summary = rows[0]
    if as_int(summary.get("scoredRelationships")) <= 0:
        raise RuntimeError("No hay relaciones OBSERVED_IN_WINDOW con scores GNN importados.")
    if as_int(summary.get("anomalyRelationships")) <= 0:
        raise RuntimeError("No hay relaciones anomalas GNN para exportar.")
    if summary.get("maxAnomalyScore") is None or as_float(summary.get("maxAnomalyScore")) <= 0:
        raise RuntimeError("maxAnomalyScore invalido o ausente.")

    return {
        "totalObservedRelationships": as_int(summary.get("totalObservedRelationships")),
        "scoredRelationships": as_int(summary.get("scoredRelationships")),
        "anomalyRelationships": as_int(summary.get("anomalyRelationships")),
        "activeModelType": clean_text((summary.get("activeModelTypes") or ["unknown"])[0]),
        "activeModelTypes": summary.get("activeModelTypes") or [],
        "baselineScoredRelationships": as_int(summary.get("baselineScoredRelationships")),
        "pygScoredRelationships": as_int(summary.get("pygScoredRelationships")),
        "pygV1ScoredRelationships": as_int(summary.get("pygV1ScoredRelationships")),
        "pygV2ScoredRelationships": as_int(summary.get("pygV2ScoredRelationships")),
        "totalWindows": as_int(summary.get("totalWindows")),
        "scoredWindows": as_int(summary.get("scoredWindows")),
        "anomalyWindows": as_int(summary.get("anomalyWindows")),
        "maxAnomalyScore": as_float(summary.get("maxAnomalyScore")),
        "meanAnomalyScore": as_float(summary.get("meanAnomalyScore")),
    }


def get_anomaly_rows(session):
    query = """
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.gnnIsAnomaly, false) = true
    OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
    RETURN
      src.ip AS srcIp,
      coalesce(src.role, '') AS srcRole,
      coalesce(src.network, '') AS srcNetwork,
      svc.id AS serviceId,
      coalesce(svc.ip, '') AS serviceIp,
      coalesce(svc.port, 0) AS servicePort,
      coalesce(svc.proto, '') AS serviceProto,
      r.windowId AS windowId,
      coalesce(w.start, '') AS windowStart,
      coalesce(w.end, '') AS windowEnd,
      coalesce(r.dominantLabel, '') AS dominantLabel,
      coalesce(r.dominantAttackPhase, w.dominantAttackPhase, '') AS dominantAttackPhase,
      coalesce(r.flows, 0) AS flows,
      coalesce(r.totalBytes, 0) AS totalBytes,
      coalesce(r.totalPackets, 0) AS totalPackets,
      r.gnnReconstructionError AS gnnReconstructionError,
      r.gnnAnomalyThreshold AS gnnAnomalyThreshold,
      r.gnnAnomalyScore AS gnnAnomalyScore,
      coalesce(r.gnnModelType, '') AS gnnModelType,
      coalesce(r.gnnModelVersion, '') AS gnnModelVersion
    ORDER BY r.gnnAnomalyScore DESC
    """
    rows = run_query(session, query)
    if not rows:
        raise RuntimeError("No se encontraron relaciones anomalas GNN en Neo4j.")
    return [normalize_anomaly_row(row) for row in rows]


def normalize_anomaly_row(row):
    return {
        "srcIp": clean_text(row.get("srcIp")),
        "srcRole": clean_text(row.get("srcRole")),
        "srcNetwork": clean_text(row.get("srcNetwork")),
        "serviceId": clean_text(row.get("serviceId")),
        "serviceIp": clean_text(row.get("serviceIp")),
        "servicePort": as_int(row.get("servicePort")),
        "serviceProto": clean_text(row.get("serviceProto")),
        "windowId": clean_text(row.get("windowId")),
        "windowStart": clean_text(row.get("windowStart")),
        "windowEnd": clean_text(row.get("windowEnd")),
        "dominantLabel": clean_text(row.get("dominantLabel")),
        "dominantAttackPhase": clean_text(row.get("dominantAttackPhase")),
        "flows": as_int(row.get("flows")),
        "totalBytes": as_int(row.get("totalBytes")),
        "totalPackets": as_int(row.get("totalPackets")),
        "gnnReconstructionError": as_float(row.get("gnnReconstructionError")),
        "gnnAnomalyThreshold": as_float(row.get("gnnAnomalyThreshold")),
        "gnnAnomalyScore": as_float(row.get("gnnAnomalyScore")),
        "gnnModelType": clean_text(row.get("gnnModelType"), MODEL_VERSION),
        "gnnModelVersion": clean_text(row.get("gnnModelVersion"), MODEL_VERSION),
    }


def visual_graph_for_row(row):
    device_id = f"Device:{row['srcIp']}"
    service_id = f"Service:{row['serviceId']}"
    window_id = f"TimeWindow:{row['windowId']}"

    return {
        "nodes": [
            {
                "id": device_id,
                "label": row["srcIp"],
                "type": "Device",
                "properties": {
                    "ip": row["srcIp"],
                    "role": row["srcRole"],
                    "network": row["srcNetwork"],
                },
            },
            {
                "id": service_id,
                "label": row["serviceId"],
                "type": "Service",
                "properties": {
                    "id": row["serviceId"],
                    "ip": row["serviceIp"],
                    "port": row["servicePort"],
                    "proto": row["serviceProto"],
                },
            },
            {
                "id": window_id,
                "label": row["windowId"],
                "type": "TimeWindow",
                "properties": {
                    "windowId": row["windowId"],
                    "start": row["windowStart"],
                    "end": row["windowEnd"],
                    "dominantAttackPhase": row["dominantAttackPhase"],
                },
            },
        ],
        "edges": [
            {
                "source": device_id,
                "target": service_id,
                "type": "OBSERVED_IN_WINDOW",
                "properties": {
                    "windowId": row["windowId"],
                    "flows": row["flows"],
                    "totalBytes": row["totalBytes"],
                    "totalPackets": row["totalPackets"],
                    "gnnAnomalyScore": row["gnnAnomalyScore"],
                    "gnnReconstructionError": row["gnnReconstructionError"],
                },
            },
            {
                "source": device_id,
                "target": window_id,
                "type": "ACTIVE_IN_WINDOW",
                "properties": {
                    "visualizationOnly": True,
                },
            },
            {
                "source": service_id,
                "target": window_id,
                "type": "OBSERVED_DURING",
                "properties": {
                    "visualizationOnly": True,
                },
            },
        ],
    }


def build_top_anomaly_subgraphs(anomaly_rows, top_n):
    subgraphs = []
    for row in anomaly_rows[:top_n]:
        item = dict(row)
        item.update(visual_graph_for_row(row))
        subgraphs.append(item)
    return {
        "description": "Top subgrafos de relaciones anomalas GNN ordenados por gnnAnomalyScore descendente.",
        "count": len(subgraphs),
        "items": subgraphs,
    }


def build_attack_sequence(anomaly_rows):
    grouped = {}
    for row in anomaly_rows:
        key = (row["windowId"], row["dominantAttackPhase"])
        if key not in grouped:
            grouped[key] = {
                "windowId": row["windowId"],
                "start": row["windowStart"],
                "end": row["windowEnd"],
                "dominantAttackPhase": row["dominantAttackPhase"],
                "scores": [],
                "sourceIps": Counter(),
                "services": Counter(),
                "labels": Counter(),
            }
        bucket = grouped[key]
        bucket["scores"].append(row["gnnAnomalyScore"])
        bucket["sourceIps"][row["srcIp"]] += 1
        bucket["services"][row["serviceId"]] += 1
        bucket["labels"][row["dominantLabel"]] += 1

    items = []
    for bucket in grouped.values():
        scores = bucket.pop("scores")
        items.append(
            {
                "windowId": bucket["windowId"],
                "start": bucket["start"],
                "end": bucket["end"],
                "dominantAttackPhase": bucket["dominantAttackPhase"],
                "anomalyCount": int(len(scores)),
                "maxAnomalyScore": float(max(scores)),
                "meanAnomalyScore": float(sum(scores) / len(scores)),
                "topSourceIps": top_counter(bucket["sourceIps"], 10),
                "topServices": top_counter(bucket["services"], 10),
                "topLabels": top_counter(bucket["labels"], 10),
            }
        )

    items.sort(key=lambda item: (sort_key_time(item["start"]), item["windowId"], item["dominantAttackPhase"]))
    return {
        "description": (
            "Reconstruccion temporal aproximada de actividad anomala. "
            "El orden temporal no implica causalidad fuerte."
        ),
        "count": len(items),
        "items": items,
    }


def build_suspicious_ip_profiles(anomaly_rows, limit):
    grouped = defaultdict(list)
    for row in anomaly_rows:
        grouped[row["srcIp"]].append(row)

    ranked = sorted(
        grouped.items(),
        key=lambda item: (-len(item[1]), -max(row["gnnAnomalyScore"] for row in item[1]), item[0]),
    )[:limit]

    profiles = []
    for ip, rows in ranked:
        rows_by_time = sorted(rows, key=lambda row: (sort_key_time(row["windowStart"]), row["windowId"]))
        phases = Counter(row["dominantAttackPhase"] for row in rows)
        labels = Counter(row["dominantLabel"] for row in rows)
        services = Counter(row["serviceId"] for row in rows)
        windows = defaultdict(list)
        for row in rows:
            windows[row["windowId"]].append(row["gnnAnomalyScore"])

        top_windows = sorted(
            [
                {
                    "windowId": window_id,
                    "anomalyCount": len(scores),
                    "maxAnomalyScore": float(max(scores)),
                }
                for window_id, scores in windows.items()
            ],
            key=lambda item: (-item["maxAnomalyScore"], item["windowId"]),
        )[:10]

        profiles.append(
            {
                "ip": ip,
                "role": rows[0]["srcRole"],
                "network": rows[0]["srcNetwork"],
                "anomalyCount": int(len(rows)),
                "maxAnomalyScore": float(max(row["gnnAnomalyScore"] for row in rows)),
                "firstAnomalyWindow": rows_by_time[0]["windowId"],
                "lastAnomalyWindow": rows_by_time[-1]["windowId"],
                "phases": top_counter(phases, 10),
                "labels": top_counter(labels, 10),
                "contactedServices": top_counter(services, 10),
                "topWindows": top_windows,
                "smallEgoGraph": build_small_ego_graph(ip, rows),
            }
        )

    return {
        "description": "Perfiles de IPs origen con mas relaciones anomalas GNN.",
        "count": len(profiles),
        "items": profiles,
    }


def build_small_ego_graph(ip, rows):
    device_id = f"Device:{ip}"
    nodes = {
        device_id: {
            "id": device_id,
            "label": ip,
            "type": "Device",
            "properties": {
                "ip": ip,
                "role": rows[0]["srcRole"],
                "network": rows[0]["srcNetwork"],
            },
        }
    }
    edges = []

    top_rows = sorted(rows, key=lambda row: -row["gnnAnomalyScore"])[:15]
    for row in top_rows:
        service_node_id = f"Service:{row['serviceId']}"
        window_node_id = f"TimeWindow:{row['windowId']}"
        nodes.setdefault(
            service_node_id,
            {
                "id": service_node_id,
                "label": row["serviceId"],
                "type": "Service",
                "properties": {
                    "id": row["serviceId"],
                    "ip": row["serviceIp"],
                    "port": row["servicePort"],
                    "proto": row["serviceProto"],
                },
            },
        )
        nodes.setdefault(
            window_node_id,
            {
                "id": window_node_id,
                "label": row["windowId"],
                "type": "TimeWindow",
                "properties": {
                    "windowId": row["windowId"],
                    "start": row["windowStart"],
                    "phase": row["dominantAttackPhase"],
                },
            },
        )
        edges.append(
            {
                "source": device_id,
                "target": service_node_id,
                "type": "OBSERVED_IN_WINDOW",
                "properties": {
                    "windowId": row["windowId"],
                    "gnnAnomalyScore": row["gnnAnomalyScore"],
                },
            }
        )
        edges.append(
            {
                "source": service_node_id,
                "target": window_node_id,
                "type": "OBSERVED_DURING",
                "properties": {
                    "visualizationOnly": True,
                },
            }
        )

    return {
        "nodes": list(nodes.values()),
        "edges": edges,
    }


def build_affected_services(anomaly_rows, limit):
    grouped = defaultdict(list)
    for row in anomaly_rows:
        grouped[row["serviceId"]].append(row)

    ranked = sorted(
        grouped.items(),
        key=lambda item: (-len(item[1]), -max(row["gnnAnomalyScore"] for row in item[1]), item[0]),
    )[:limit]

    services = []
    for service_id, rows in ranked:
        scores = [row["gnnAnomalyScore"] for row in rows]
        services.append(
            {
                "serviceId": service_id,
                "serviceIp": rows[0]["serviceIp"],
                "port": rows[0]["servicePort"],
                "proto": rows[0]["serviceProto"],
                "anomalyCount": int(len(rows)),
                "uniqueSourceIps": int(len({row["srcIp"] for row in rows})),
                "maxAnomalyScore": float(max(scores)),
                "meanAnomalyScore": float(sum(scores) / len(scores)),
                "phases": top_counter(Counter(row["dominantAttackPhase"] for row in rows), 10),
                "labels": top_counter(Counter(row["dominantLabel"] for row in rows), 10),
            }
        )

    return {
        "description": "Servicios con mas relaciones anomalas GNN entrantes.",
        "count": len(services),
        "items": services,
    }


def build_anomaly_cases(top_rows, generated_at):
    cases = []
    for row in top_rows:
        case_id = "case_" + "_".join(
            [
                normalize_id(row["windowId"]),
                normalize_id(row["srcIp"]),
                normalize_id(row["serviceId"]),
            ]
        )
        severity = score_severity(row["gnnAnomalyScore"])
        case = {
            "caseId": case_id,
            "title": f"Anomalia GNN {row['srcIp']} -> {row['serviceId']} en {row['windowId']}",
            "severity": severity,
            "srcIp": row["srcIp"],
            "serviceId": row["serviceId"],
            "windowId": row["windowId"],
            "phase": row["dominantAttackPhase"],
            "label": row["dominantLabel"],
            "anomalyScore": row["gnnAnomalyScore"],
            "explanation": (
                "Relacion observada con error de reconstruccion elevado frente al umbral "
                "del autoencoder. La fase y la etiqueta se usan para explicacion/evaluacion, "
                "no como features de entrenamiento."
            ),
            "generatedAt": generated_at,
            "modelType": row["gnnModelType"],
            "modelVersion": row["gnnModelVersion"],
            "graph": visual_graph_for_row(row),
        }
        cases.append(case)

    return {
        "description": "Casos concretos idempotentes por windowId, srcIp y serviceId.",
        "count": len(cases),
        "items": cases,
    }


def build_topology_overview(session, global_summary):
    counts_query = """
    MATCH (d:Device)
    WITH count(d) AS devices
    MATCH (s:Service)
    WITH devices, count(s) AS services
    MATCH (w:TimeWindow)
    WITH devices, services, count(w) AS timeWindows
    MATCH ()-[r:OBSERVED_IN_WINDOW]->()
    WITH devices, services, timeWindows, count(r) AS observedRelationships
    OPTIONAL MATCH (n:NetworkSegment)
    RETURN
      devices,
      services,
      count { MATCH (:Device:ProtectedEnterpriseAsset) } AS protectedEnterpriseAssets,
      count { MATCH (:Device:KnownScenarioAsset) } AS knownScenarioAssets,
      count { MATCH (:Device:ExternalObservedEndpoint) } AS externalObservedEndpoints,
      count { MATCH (:Service:CandidateEnterpriseService) } AS candidateEnterpriseServices,
      count { MATCH (:Service:ScannedPortEndpoint) } AS scannedPortEndpoints,
      count { MATCH (:Service:ExternalServiceEndpoint) } AS externalServiceEndpoints,
      timeWindows,
      observedRelationships,
      count(n) AS networkSegments
    """
    segment_query = """
    MATCH (n:NetworkSegment)
    OPTIONAL MATCH (d:Device)-[:BELONGS_TO]->(n)
    RETURN
      n.name AS segment,
      count(d) AS devices
    ORDER BY devices DESC, segment ASC
    LIMIT 20
    """
    devices_query = """
    MATCH (d:Device)-[r:OBSERVED_IN_WINDOW]->()
    RETURN
      d.ip AS ip,
      coalesce(d.role, '') AS role,
      coalesce(d.network, '') AS network,
      count(r) AS observedRelationships,
      sum(coalesce(r.flows, 0)) AS flows,
      sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelationships,
      max(r.gnnAnomalyScore) AS maxAnomalyScore
    ORDER BY observedRelationships DESC, anomalyRelationships DESC, ip ASC
    LIMIT 20
    """
    services_query = """
    MATCH ()-[r:OBSERVED_IN_WINDOW]->(s:Service)
    WHERE coalesce(s.isCandidateEnterpriseService, false) = true
    RETURN
      s.id AS serviceId,
      coalesce(s.ip, '') AS serviceIp,
      coalesce(s.port, 0) AS port,
      coalesce(s.proto, '') AS proto,
      count(r) AS observedRelationships,
      sum(coalesce(r.flows, 0)) AS flows,
      sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelationships,
      max(r.gnnAnomalyScore) AS maxAnomalyScore
    ORDER BY observedRelationships DESC, serviceId ASC
    LIMIT 20
    """
    scanned_services_query = """
    MATCH ()-[r:OBSERVED_IN_WINDOW]->(s:Service)
    WHERE coalesce(s.isScannedPortEndpoint, false) = true
    RETURN
      coalesce(s.ip, '') AS serviceIp,
      count(DISTINCT s.id) AS scannedPortEndpoints,
      count(r) AS observedRelationships,
      count(DISTINCT r.windowId) AS observedWindows,
      max(r.gnnAnomalyScore) AS maxAnomalyScore,
      collect(DISTINCT s.port)[0..12] AS samplePorts
    ORDER BY scannedPortEndpoints DESC, observedRelationships DESC, serviceIp ASC
    LIMIT 20
    """
    anomalous_services_query = """
    MATCH ()-[r:OBSERVED_IN_WINDOW]->(s:Service)
    WHERE coalesce(r.gnnIsAnomaly, false) = true
    RETURN
      s.id AS serviceId,
      coalesce(s.ip, '') AS serviceIp,
      coalesce(s.port, 0) AS port,
      coalesce(s.proto, '') AS proto,
      count(r) AS anomalyRelationships,
      count(DISTINCT startNode(r).ip) AS uniqueSourceIps,
      max(r.gnnAnomalyScore) AS maxAnomalyScore,
      avg(r.gnnAnomalyScore) AS meanAnomalyScore
    ORDER BY anomalyRelationships DESC, maxAnomalyScore DESC, serviceId ASC
    LIMIT 20
    """

    counts = run_query(session, counts_query)[0]
    return {
        "description": "Vista resumida de topologia y actividad. No exporta el grafo completo.",
        "globalCounts": {
            **global_summary,
            "devices": as_int(counts.get("devices")),
            "services": as_int(counts.get("services")),
            "protectedEnterpriseAssets": as_int(counts.get("protectedEnterpriseAssets")),
            "knownScenarioAssets": as_int(counts.get("knownScenarioAssets")),
            "externalObservedEndpoints": as_int(counts.get("externalObservedEndpoints")),
            "candidateEnterpriseServices": as_int(counts.get("candidateEnterpriseServices")),
            "scannedPortEndpoints": as_int(counts.get("scannedPortEndpoints")),
            "externalServiceEndpoints": as_int(counts.get("externalServiceEndpoints")),
            "timeWindows": as_int(counts.get("timeWindows")),
            "observedRelationships": as_int(counts.get("observedRelationships")),
            "networkSegments": as_int(counts.get("networkSegments")),
        },
        "networkSegments": run_query(session, segment_query),
        "topDevicesByActivity": run_query(session, devices_query),
        "topServicesByActivity": run_query(session, services_query),
        "topCandidateServicesByActivity": run_query(session, services_query),
        "scannedPortsByTarget": run_query(session, scanned_services_query),
        "servicesWithMostAnomalies": run_query(session, anomalous_services_query),
    }


def build_demo_queries():
    return """// Workflow 08 - Consultas Cypher de solo lectura para demo
// Todas estas consultas son read-only.

// 1. Top anomalías GNN.
MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE coalesce(r.gnnIsAnomaly, false) = true
RETURN src.ip AS srcIp, svc.id AS serviceId, r.windowId AS windowId,
       r.dominantLabel AS label, r.dominantAttackPhase AS phase,
       r.gnnAnomalyScore AS anomalyScore
ORDER BY anomalyScore DESC
LIMIT 25;

// 2. Top ventanas anómalas.
MATCH (w:TimeWindow)
WHERE coalesce(w.gnnHasAnomaly, false) = true
RETURN w.windowId AS windowId, w.start AS start, w.end AS end,
       w.dominantAttackPhase AS phase, w.gnnAnomalyCount AS anomalyCount,
       w.gnnMaxAnomalyScore AS maxScore
ORDER BY maxScore DESC
LIMIT 25;

// 3. Top servicios afectados.
MATCH ()-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE coalesce(r.gnnIsAnomaly, false) = true
RETURN svc.id AS serviceId, svc.ip AS serviceIp, svc.port AS port, svc.proto AS proto,
       count(r) AS anomalyCount, count(DISTINCT startNode(r).ip) AS uniqueSourceIps,
       max(r.gnnAnomalyScore) AS maxScore, avg(r.gnnAnomalyScore) AS meanScore
ORDER BY anomalyCount DESC, maxScore DESC
LIMIT 25;

// 4. Top IPs sospechosas.
MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->()
WHERE coalesce(r.gnnIsAnomaly, false) = true
RETURN src.ip AS srcIp, src.role AS role, src.network AS network,
       count(r) AS anomalyCount, max(r.gnnAnomalyScore) AS maxScore,
       collect(DISTINCT r.dominantAttackPhase)[0..10] AS phases
ORDER BY anomalyCount DESC, maxScore DESC
LIMIT 25;

// 5. Secuencia temporal de anomalías por fase.
MATCH ()-[r:OBSERVED_IN_WINDOW]->()
WHERE coalesce(r.gnnIsAnomaly, false) = true
MATCH (w:TimeWindow {windowId: r.windowId})
RETURN w.windowId AS windowId, w.start AS start, w.end AS end,
       coalesce(r.dominantAttackPhase, w.dominantAttackPhase, 'unknown') AS phase,
       count(r) AS anomalyCount, max(r.gnnAnomalyScore) AS maxScore
ORDER BY start ASC, windowId ASC, phase ASC;

// 6. Ego graph de una IP sospechosa. Sustituir $ip por una IP del top.
MATCH (src:Device {ip: $ip})-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE coalesce(r.gnnIsAnomaly, false) = true
RETURN src, r, svc
ORDER BY r.gnnAnomalyScore DESC
LIMIT 25;

// 7. Subgrafo de una anomalía concreta. Sustituir parámetros.
MATCH (src:Device {ip: $srcIp})-[r:OBSERVED_IN_WINDOW {windowId: $windowId}]->(svc:Service {id: $serviceId})
OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
RETURN src, r, svc, w;

// 8. Resumen global de scores.
MATCH ()-[r:OBSERVED_IN_WINDOW]->()
WITH count(r) AS totalObserved,
     sum(CASE WHEN r.gnnReconstructionError IS NOT NULL THEN 1 ELSE 0 END) AS scoredRelationships,
     sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelationships,
     max(r.gnnAnomalyScore) AS maxAnomalyScore,
     avg(r.gnnAnomalyScore) AS meanAnomalyScore
MATCH (w:TimeWindow)
RETURN totalObserved, scoredRelationships, anomalyRelationships,
       maxAnomalyScore, meanAnomalyScore,
       count(w) AS totalWindows,
       sum(CASE WHEN w.gnnScoredRelationships IS NOT NULL THEN 1 ELSE 0 END) AS scoredWindows,
       sum(CASE WHEN coalesce(w.gnnHasAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyWindows;

// 9. Listar mapas internos agregados.
MATCH (g:VizGraph)
WHERE g.id STARTS WITH 'viz_internal_'
RETURN g.id AS id, g.title AS title, g.mode AS mode, g.period AS period,
       g.nodeCount AS nodes, g.relationshipCount AS relationships
ORDER BY g.id;

// 10. Ver un mapa interno agregado. Sustituir $graphId por el id deseado.
MATCH p = (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)
WHERE a.graphId = $graphId
RETURN p
ORDER BY r.totalBytes DESC;

// 11. Listar mapas del escenario completo conocido.
MATCH (g:VizGraph)
WHERE g.id STARTS WITH 'viz_scenario_'
RETURN g.id AS id, g.title AS title, g.period AS period,
       g.nodeCount AS nodes, g.relationshipCount AS relationships,
       g.attackerIncluded AS attackerIncluded
ORDER BY g.id;

// 12. Ver el mapa del atacante durante el ataque.
MATCH p = (a:VizNode)-[r:VIZ_SCENARIO_COMMUNICATES]->(b:VizNode)
WHERE a.graphId = 'viz_scenario_attacker_during_attack'
RETURN p
ORDER BY r.totalBytes DESC, r.flows DESC;

// 13. Tabla de escaneos y servicios nuevos.
MATCH (a:VizNode)-[r:VIZ_SCENARIO_COMMUNICATES]->(b:VizNode)
WHERE a.graphId = 'viz_scenario_scans_and_new_services'
RETURN a.displayLabel AS src, a.role AS srcRole,
       b.displayLabel AS service, r.totalBytesHuman AS bytes,
       r.flows AS flows, r.newDuringAttack AS newDuringAttack,
       r.phases AS phases, r.anomalyCount AS anomalies
ORDER BY coalesce(r.newDuringAttack,false) DESC, r.flows DESC, r.totalBytes DESC;
"""


def format_score(value):
    return f"{as_float(value):.2f}"


def readable_phase(phase):
    text = clean_text(phase).replace("_", " ").strip()
    if text.lower() == "dnsteal":
        return "DNSteal"
    if text.lower() == "dirb":
        return "DIRB"
    return text.title()


def build_visual_queries():
    return """// Workflow 08 - Consultas visuales limpias para Neo4j Browser
// Estas consultas usan solo la capa de presentacion Viz*.

// 0. Estilo recomendado para mapas internos.
// Pegarlo primero en Neo4j Browser. Si no se aplica, Browser puede mostrar el tipo
// de relacion VIZ_CONSUMES_INTERNAL en vez de los bytes.
:style
node.VizInternalDevice {
  color: #FFD84A;
  border-color: #9A7A00;
  text-color-internal: #000000;
  caption: "{displayLabel}";
  diameter: 55px;
}
node.VizInternalAttackerDevice {
  color: #E53935;
  border-color: #8B0000;
  text-color-internal: #FFFFFF;
  caption: "{displayLabel}";
  diameter: 65px;
}
node.VizInternalService {
  color: #2196F3;
  border-color: #0D47A1;
  text-color-internal: #FFFFFF;
  caption: "{displayLabel}";
  diameter: 65px;
}
relationship.VIZ_CONSUMES_INTERNAL {
  color: #B0B0B0;
  shaft-width: 3px;
  caption: "{totalBytesHuman}";
}
node.VizScenarioDevice {
  color: #90A4AE;
  border-color: #455A64;
  text-color-internal: #000000;
  caption: "{displayLabel}";
  diameter: 58px;
}
node.VizScenarioAttackerDevice {
  color: #E53935;
  border-color: #8B0000;
  text-color-internal: #FFFFFF;
  caption: "{displayLabel}";
  diameter: 70px;
}
node.VizScenarioService {
  color: #90A4AE;
  border-color: #0D47A1;
  text-color-internal: #FFFFFF;
  caption: "{displayLabel}";
  diameter: 64px;
}
relationship.VIZ_SCENARIO_COMMUNICATES {
  color: #B0B0B0;
  shaft-width: 3px;
  caption: "{displayLabel}";
}

// 1. Ver secuencia del ataque.
MATCH (a:VizNode)-[r:NEXT_PHASE]->(b:VizNode)
WHERE a.graphId = 'viz_attack_timeline'
RETURN a, r, b;

// 2. Ver impacto del atacante.
MATCH (a:VizNode)-[r]->(b:VizNode)
WHERE a.graphId = 'viz_attacker_impact'
RETURN a, r, b;

// 3. Ver casos criticos.
MATCH (a:VizNode)-[r]->(b:VizNode)
WHERE a.graphId = 'viz_critical_cases'
RETURN a, r, b;

// 4. Ver patron DIRB.
MATCH (a:VizNode)-[r]->(b:VizNode)
WHERE a.graphId = 'viz_dirb_pattern'
RETURN a, r, b;

// 5. Ver topologia empresarial resumida.
MATCH (a:VizNode)-[r]->(b:VizNode)
WHERE a.graphId = 'viz_enterprise_topology'
RETURN a, r, b;

// 6. Ver flujo anomalo agregado entre zonas.
MATCH (a:VizNode)-[r]->(b:VizNode)
WHERE a.graphId = 'viz_zone_anomaly_flow'
RETURN a, r, b;

// 7. Ver resumen de exposicion externa observada.
MATCH (a:VizNode)-[r]->(b:VizNode)
WHERE a.graphId = 'viz_external_exposure_summary'
RETURN a, r, b;

// 8. Ver resumen de puertos posiblemente escaneados.
MATCH (a:VizNode)-[r]->(b:VizNode)
WHERE a.graphId = 'viz_scanned_ports_summary'
RETURN a, r, b;

// 9. Ver mapa empleados internos antes del ataque.
MATCH p = (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)
WHERE a.graphId = 'viz_internal_employees_before_attack'
RETURN p
ORDER BY r.totalBytes DESC;

// 10. Ver mapa empleados internos durante el ataque.
MATCH p = (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)
WHERE a.graphId = 'viz_internal_employees_during_attack'
RETURN p
ORDER BY r.totalBytes DESC;

// 11. Ver mapa empleados internos completo.
MATCH p = (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)
WHERE a.graphId = 'viz_internal_employees_full_dataset'
RETURN p
ORDER BY r.totalBytes DESC;

// 12. Ver mapa red interna antes del ataque.
MATCH p = (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)
WHERE a.graphId = 'viz_internal_enterprise_before_attack'
RETURN p
ORDER BY r.totalBytes DESC;

// 13. Ver mapa red interna durante el ataque.
MATCH p = (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)
WHERE a.graphId = 'viz_internal_enterprise_during_attack'
RETURN p
ORDER BY r.totalBytes DESC;

// 14. Ver mapa red interna completo.
MATCH p = (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)
WHERE a.graphId = 'viz_internal_enterprise_full_dataset'
RETURN p
ORDER BY r.totalBytes DESC;

// 15. Ver tabla legible de un mapa interno.
MATCH (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)
WHERE a.graphId = 'viz_internal_enterprise_during_attack'
RETURN
  a.displayLabel AS device,
  b.displayLabel AS service,
  r.totalBytesHuman AS bytes,
  r.flows AS flows,
  r.windows AS windows,
  r.anomalyCount AS anomalies,
  r.maxAnomalyScore AS maxScore
ORDER BY r.totalBytes DESC;

// 16. Listar mapas del escenario conocido.
MATCH (g:VizGraph)
WHERE g.id STARTS WITH 'viz_scenario_'
RETURN g.id AS id, g.title AS title, g.period AS period,
       g.nodeCount AS nodes, g.relationshipCount AS relationships,
       g.attackerIncluded AS attackerIncluded
ORDER BY g.id;

// 17. Ver mapa del atacante durante el ataque.
MATCH p = (a:VizNode)-[r:VIZ_SCENARIO_COMMUNICATES]->(b:VizNode)
WHERE a.graphId = 'viz_scenario_attacker_during_attack'
RETURN p
ORDER BY r.totalBytes DESC, r.flows DESC;

// 18. Tabla del atacante.
MATCH (a:VizNode)-[r:VIZ_SCENARIO_COMMUNICATES]->(b:VizNode)
WHERE a.graphId = 'viz_scenario_attacker_during_attack'
RETURN
  a.displayLabel AS device,
  a.role AS role,
  a.network AS srcNetwork,
  b.displayLabel AS service,
  b.network AS serviceNetwork,
  r.totalBytesHuman AS bytes,
  r.flows AS flows,
  r.windows AS windows,
  r.phases AS phases,
  r.anomalyCount AS anomalies,
  r.maxAnomalyScore AS maxScore
ORDER BY r.totalBytes DESC, r.flows DESC;

// 19. Ver mapa completo durante ataque.
MATCH p = (a:VizNode)-[r:VIZ_SCENARIO_COMMUNICATES]->(b:VizNode)
WHERE a.graphId = 'viz_scenario_known_during_attack'
RETURN p
ORDER BY r.totalBytes DESC, r.flows DESC;

// 20. Tabla de relaciones nuevas o escaneo.
MATCH (a:VizNode)-[r:VIZ_SCENARIO_COMMUNICATES]->(b:VizNode)
WHERE a.graphId = 'viz_scenario_scans_and_new_services'
RETURN
  a.displayLabel AS src,
  a.role AS srcRole,
  b.displayLabel AS service,
  r.totalBytesHuman AS bytes,
  r.flows AS flows,
  r.newDuringAttack AS newDuringAttack,
  r.serviceSeenBefore AS serviceSeenBefore,
  r.relationSeenBefore AS relationSeenBefore,
  r.phases AS phases,
  r.anomalyCount AS anomalies
ORDER BY coalesce(r.newDuringAttack,false) DESC, r.flows DESC, r.totalBytes DESC;

// 21. Listar vistas disponibles.
MATCH (g:VizGraph)
RETURN g.id AS graphId, g.title AS title, g.description AS description,
       g.nodeCount AS nodes, g.relationshipCount AS relationships
ORDER BY g.id;
"""


def create_visual_constraints(session):
    session.run(
        """
        CREATE CONSTRAINT viz_node_id IF NOT EXISTS
        FOR (v:VizNode)
        REQUIRE v.id IS UNIQUE
        """
    ).consume()
    session.run(
        """
        CREATE CONSTRAINT viz_graph_id IF NOT EXISTS
        FOR (g:VizGraph)
        REQUIRE g.id IS UNIQUE
        """
    ).consume()


def reset_visual_graph(session, graph_id):
    session.run(
        """
        MATCH (n:VizNode)
        WHERE n.graphId = $graphId
        DETACH DELETE n
        """,
        graphId=graph_id,
    ).consume()
    session.run(
        """
        MATCH (g:VizGraph {id: $graphId})
        DETACH DELETE g
        """,
        graphId=graph_id,
    ).consume()


def create_visual_graph_metadata(session, graph_id, title, description, generated_at):
    session.run(
        """
        MERGE (g:VizGraph {id: $graphId})
        ON CREATE SET g.createdAt = $generatedAt
        SET
          g.graphId = $graphId,
          g.title = $title,
          g.label = $title,
          g.description = $description,
          g.updatedAt = $generatedAt,
          g.nodeCount = 0,
          g.relationshipCount = 0
        """,
        graphId=graph_id,
        title=title,
        description=description,
        generatedAt=generated_at,
    ).consume()


def finalize_visual_graph(session, graph_id, browser_query):
    node_record = session.run(
        """
        MATCH (n:VizNode {graphId: $graphId})
        RETURN count(n) AS nodes
        """,
        graphId=graph_id,
    ).single()
    rel_record = session.run(
        """
        MATCH (:VizNode {graphId: $graphId})-[r]->(:VizNode {graphId: $graphId})
        RETURN count(r) AS relationships
        """,
        graphId=graph_id,
    ).single()
    nodes = as_int(node_record["nodes"] if node_record else 0)
    relationships = as_int(rel_record["relationships"] if rel_record else 0)
    graph = session.run(
        """
        MATCH (g:VizGraph {id: $graphId})
        SET
          g.nodeCount = $nodes,
          g.relationshipCount = $relationships,
          g.query = $browserQuery
        RETURN
          g.id AS graphId,
          g.title AS title,
          g.description AS description,
          g.nodeCount AS nodes,
          g.relationshipCount AS relationships,
          g.query AS query
        """,
        graphId=graph_id,
        nodes=nodes,
        relationships=relationships,
        browserQuery=browser_query,
    ).single()
    return graph.data() if graph else {
        "graphId": graph_id,
        "nodes": nodes,
        "relationships": relationships,
        "query": query,
    }


def create_viz_nodes(session, label, rows):
    if not rows:
        return
    allowed_labels = {
        "VizPhase",
        "VizIp",
        "VizService",
        "VizCase",
        "VizWindow",
        "VizZone",
        "VizInternalDevice",
        "VizInternalAttackerDevice",
        "VizInternalService",
        "VizScenarioDevice",
        "VizScenarioAttackerDevice",
        "VizScenarioService",
    }
    if label not in allowed_labels:
        raise RuntimeError(f"Label visual no permitido: {label}")

    query = f"""
    UNWIND $rows AS row
    MERGE (n:VizNode:{label} {{id: row.id}})
    ON CREATE SET n.createdAt = row.createdAt
    SET n += row.properties,
        n.graphId = row.graphId,
        n.label = row.label,
        n.description = row.description,
        n.updatedAt = row.updatedAt
    """
    session.run(query, rows=rows).consume()


def create_viz_relationships(session, relationship_type, rows):
    if not rows:
        return
    allowed_types = {
        "NEXT_PHASE",
        "VIZ_ATTACKS",
        "VIZ_RELATED_TO_PHASE",
        "VIZ_INVOLVES_SOURCE",
        "VIZ_INVOLVES_SERVICE",
        "VIZ_OCCURS_IN",
        "VIZ_HAS_PHASE",
        "VIZ_SOURCE_OF",
        "VIZ_HAS_WINDOW",
        "VIZ_TARGETS",
        "VIZ_HAS_ASSET",
        "VIZ_EXPOSES_SERVICE",
        "VIZ_ZONE_FLOW",
        "VIZ_EXTERNAL_CONTACT",
        "VIZ_TARGETS_SCANNED_PORT",
        "VIZ_CONSUMES_INTERNAL",
        "VIZ_SCENARIO_COMMUNICATES",
    }
    if relationship_type not in allowed_types:
        raise RuntimeError(f"Relacion visual no permitida: {relationship_type}")

    query = f"""
    UNWIND $rows AS row
    MATCH (a:VizNode {{id: row.source}})
    MATCH (b:VizNode {{id: row.target}})
    MERGE (a)-[r:{relationship_type}]->(b)
    SET r += row.properties,
        r.graphId = row.graphId,
        r.updatedAt = row.updatedAt
    """
    session.run(query, rows=rows).consume()


def base_viz_row(graph_id, node_id, label, description, generated_at, properties):
    return {
        "id": node_id,
        "graphId": graph_id,
        "label": label,
        "description": description,
        "createdAt": generated_at,
        "updatedAt": generated_at,
        "properties": {
            "id": node_id,
            "graphId": graph_id,
            "label": label,
            "description": description,
            "createdAt": generated_at,
            "updatedAt": generated_at,
            **properties,
        },
    }


def base_viz_rel(graph_id, source, target, generated_at, properties=None):
    return {
        "graphId": graph_id,
        "source": source,
        "target": target,
        "updatedAt": generated_at,
        "properties": {
            "graphId": graph_id,
            "createdAt": generated_at,
            "updatedAt": generated_at,
            **(properties or {}),
        },
    }


def create_viz_attack_timeline(session, generated_at):
    graph_id = "viz_attack_timeline"
    title = "Secuencia visual de fases anomalas"
    description = "Cadena resumida de fases con ventanas GNN anomalas. Es una reconstruccion temporal aproximada."
    query = "MATCH (a:VizNode)-[r:NEXT_PHASE]->(b:VizNode)\nWHERE a.graphId = 'viz_attack_timeline'\nRETURN a, r, b;"

    reset_visual_graph(session, graph_id)
    create_visual_graph_metadata(session, graph_id, title, description, generated_at)

    rows = run_query(
        session,
        """
        MATCH (w:TimeWindow)
        WHERE coalesce(w.gnnHasAnomaly, false) = true
        WITH w, CASE
          WHEN w.dominantAttackPhase IS NULL OR trim(toString(w.dominantAttackPhase)) = ''
          THEN 'unknown'
          ELSE toString(w.dominantAttackPhase)
        END AS phase
        WHERE phase <> 'benign_time'
        WITH
          phase,
          min(toString(w.start)) AS firstSeen,
          max(toString(w.end)) AS lastSeen,
          sum(coalesce(w.gnnAnomalyCount, 0)) AS anomalyCount,
          max(w.gnnMaxAnomalyScore) AS maxScore,
          collect(w.windowId)[0..12] AS windows
        ORDER BY firstSeen ASC, phase ASC
        RETURN phase, firstSeen, lastSeen, anomalyCount, maxScore, windows
        """
    )

    if not rows:
        rows = run_query(
            session,
            """
            MATCH ()-[r:OBSERVED_IN_WINDOW]->()
            WHERE coalesce(r.gnnIsAnomaly, false) = true
            MATCH (w:TimeWindow {windowId: r.windowId})
            WITH w, coalesce(r.dominantAttackPhase, 'unknown') AS phase, r
            WHERE phase <> 'benign_time'
            WITH
              phase,
              min(toString(w.start)) AS firstSeen,
              max(toString(w.end)) AS lastSeen,
              count(r) AS anomalyCount,
              max(r.gnnAnomalyScore) AS maxScore,
              collect(DISTINCT w.windowId)[0..12] AS windows
            ORDER BY firstSeen ASC, phase ASC
            RETURN phase, firstSeen, lastSeen, anomalyCount, maxScore, windows
            """
        )

    nodes = []
    rels = []
    previous_id = None
    for index, row in enumerate(rows, start=1):
        phase = clean_text(row.get("phase"))
        node_id = f"{graph_id}:phase:{normalize_id(phase)}"
        label = (
            f"{index}. {readable_phase(phase)}\n"
            f"{as_int(row.get('anomalyCount'))} anomalías\n"
            f"maxScore {format_score(row.get('maxScore'))}"
        )
        nodes.append(
            base_viz_row(
                graph_id,
                node_id,
                label,
                f"Fase {phase} con actividad anomala agregada.",
                generated_at,
                {
                    "phase": phase,
                    "order": index,
                    "timeRange": f"{clean_text(row.get('firstSeen'), '')} - {clean_text(row.get('lastSeen'), '')}",
                    "anomalyCount": as_int(row.get("anomalyCount")),
                    "maxScore": as_float(row.get("maxScore")),
                    "windows": row.get("windows") or [],
                },
            )
        )
        if previous_id:
            rels.append(
                base_viz_rel(
                    graph_id,
                    previous_id,
                    node_id,
                    generated_at,
                    {"order": index - 1},
                )
            )
        previous_id = node_id

    create_viz_nodes(session, "VizPhase", nodes)
    create_viz_relationships(session, "NEXT_PHASE", rels)
    return finalize_visual_graph(session, graph_id, query)


def select_suspicious_ip(anomaly_rows):
    grouped = defaultdict(list)
    for row in anomaly_rows:
        grouped[row["srcIp"]].append(row)

    attacker_candidates = {
        ip: rows
        for ip, rows in grouped.items()
        if any("attacker" in clean_text(row["srcRole"], "").lower() for row in rows)
    }
    candidates = attacker_candidates or grouped
    return sorted(
        candidates.items(),
        key=lambda item: (-max(row["gnnAnomalyScore"] for row in item[1]), -len(item[1]), item[0]),
    )[0]


def create_viz_attacker_impact(session, anomaly_rows, generated_at):
    graph_id = "viz_attacker_impact"
    title = "Impacto visual de IP sospechosa"
    description = "Vista centrada en la IP atacante o mas sospechosa y sus servicios afectados."
    query = "MATCH (a:VizNode)-[r]->(b:VizNode)\nWHERE a.graphId = 'viz_attacker_impact'\nRETURN a, r, b;"

    reset_visual_graph(session, graph_id)
    create_visual_graph_metadata(session, graph_id, title, description, generated_at)

    ip, rows = select_suspicious_ip(anomaly_rows)
    rows = sorted(rows, key=lambda row: -row["gnnAnomalyScore"])
    service_groups = defaultdict(list)
    phase_groups = defaultdict(list)
    for row in rows:
        service_groups[row["serviceId"]].append(row)
        if row["dominantAttackPhase"] != "benign_time":
            phase_groups[row["dominantAttackPhase"]].append(row)

    selected_services = sorted(
        service_groups.items(),
        key=lambda item: (-max(row["gnnAnomalyScore"] for row in item[1]), -len(item[1]), item[0]),
    )[:10]
    selected_phases = sorted(
        phase_groups.items(),
        key=lambda item: (-len(item[1]), -max(row["gnnAnomalyScore"] for row in item[1]), item[0]),
    )[:6]

    ip_rows = rows
    ip_node_id = f"{graph_id}:ip:{normalize_id(ip)}"
    nodes_ip = [
        base_viz_row(
            graph_id,
            ip_node_id,
            f"IP sospechosa\n{ip}\nmaxScore {format_score(ip_rows[0]['gnnAnomalyScore'])}",
            "IP origen con actividad anomala destacada.",
            generated_at,
            {
                "ip": ip,
                "role": ip_rows[0]["srcRole"],
                "network": ip_rows[0]["srcNetwork"],
                "score": as_float(ip_rows[0]["gnnAnomalyScore"]),
                "anomalyCount": len(ip_rows),
            },
        )
    ]
    nodes_services = []
    nodes_phases = []
    attack_rels = []
    phase_rels = []

    for service_id, service_rows in selected_services:
        best = sorted(service_rows, key=lambda row: -row["gnnAnomalyScore"])[0]
        service_node_id = f"{graph_id}:service:{normalize_id(service_id)}"
        nodes_services.append(
            base_viz_row(
                graph_id,
                service_node_id,
                f"{service_id}\n{len(service_rows)} anomalías\nmax {format_score(best['gnnAnomalyScore'])}",
                "Servicio afectado por la IP sospechosa.",
                generated_at,
                {
                    "serviceId": service_id,
                    "ip": best["serviceIp"],
                    "port": best["servicePort"],
                    "proto": best["serviceProto"],
                    "score": best["gnnAnomalyScore"],
                    "anomalyCount": len(service_rows),
                },
            )
        )
        attack_rels.append(
            base_viz_rel(
                graph_id,
                ip_node_id,
                service_node_id,
                generated_at,
                {
                    "phase": best["dominantAttackPhase"],
                    "score": best["gnnAnomalyScore"],
                    "windowId": best["windowId"],
                    "label": best["dominantLabel"],
                    "anomalyCount": len(service_rows),
                },
            )
        )

    for phase, phase_rows in selected_phases:
        best = sorted(phase_rows, key=lambda row: -row["gnnAnomalyScore"])[0]
        phase_node_id = f"{graph_id}:phase:{normalize_id(phase)}"
        nodes_phases.append(
            base_viz_row(
                graph_id,
                phase_node_id,
                f"{readable_phase(phase)}\n{len(phase_rows)} anomalías",
                "Fase relacionada con la IP sospechosa.",
                generated_at,
                {
                    "phase": phase,
                    "score": best["gnnAnomalyScore"],
                    "anomalyCount": len(phase_rows),
                },
            )
        )
        phase_rels.append(
            base_viz_rel(
                graph_id,
                ip_node_id,
                phase_node_id,
                generated_at,
                {"score": best["gnnAnomalyScore"], "anomalyCount": len(phase_rows)},
            )
        )

    create_viz_nodes(session, "VizIp", nodes_ip)
    create_viz_nodes(session, "VizService", nodes_services)
    create_viz_nodes(session, "VizPhase", nodes_phases)
    create_viz_relationships(session, "VIZ_ATTACKS", attack_rels)
    create_viz_relationships(session, "VIZ_RELATED_TO_PHASE", phase_rels)
    return finalize_visual_graph(session, graph_id, query)


def create_viz_critical_cases(session, anomaly_rows, generated_at):
    graph_id = "viz_critical_cases"
    title = "Casos criticos GNN"
    description = "Cinco casos anomalos no benignos con mayor score para capturas de demo."
    query = "MATCH (a:VizNode)-[r]->(b:VizNode)\nWHERE a.graphId = 'viz_critical_cases'\nRETURN a, r, b;"

    reset_visual_graph(session, graph_id)
    create_visual_graph_metadata(session, graph_id, title, description, generated_at)

    rows = [row for row in anomaly_rows if row["dominantAttackPhase"] != "benign_time"][:5]
    if not rows:
        rows = anomaly_rows[:5]

    nodes_by_type = {
        "VizCase": [],
        "VizIp": [],
        "VizService": [],
        "VizWindow": [],
        "VizPhase": [],
    }
    seen_nodes = set()
    rels_source = []
    rels_service = []
    rels_window = []
    rels_phase = []

    def add_node(node_type, node):
        if node["id"] in seen_nodes:
            return
        seen_nodes.add(node["id"])
        nodes_by_type[node_type].append(node)

    for index, row in enumerate(rows, start=1):
        case_id = f"{graph_id}:case:{normalize_id(row['windowId'])}:{normalize_id(row['srcIp'])}:{normalize_id(row['serviceId'])}"
        ip_id = f"{graph_id}:ip:{normalize_id(row['srcIp'])}"
        service_id = f"{graph_id}:service:{normalize_id(row['serviceId'])}"
        window_id = f"{graph_id}:window:{normalize_id(row['windowId'])}"
        phase_id = f"{graph_id}:phase:{normalize_id(row['dominantAttackPhase'])}"
        severity = score_severity(row["gnnAnomalyScore"])

        add_node(
            "VizCase",
            base_viz_row(
                graph_id,
                case_id,
                f"{severity.title()}\n{readable_phase(row['dominantAttackPhase'])}\nscore {format_score(row['gnnAnomalyScore'])}",
                "Caso critico de anomalia GNN.",
                generated_at,
                {
                    "score": row["gnnAnomalyScore"],
                    "severity": severity,
                    "phase": row["dominantAttackPhase"],
                    "labelRaw": row["dominantLabel"],
                    "windowId": row["windowId"],
                    "order": index,
                },
            ),
        )
        add_node(
            "VizIp",
            base_viz_row(
                graph_id,
                ip_id,
                f"Origen\n{row['srcIp']}",
                "IP origen involucrada en caso critico.",
                generated_at,
                {
                    "ip": row["srcIp"],
                    "role": row["srcRole"],
                    "network": row["srcNetwork"],
                },
            ),
        )
        add_node(
            "VizService",
            base_viz_row(
                graph_id,
                service_id,
                f"Servicio\n{row['serviceId']}",
                "Servicio involucrado en caso critico.",
                generated_at,
                {
                    "serviceId": row["serviceId"],
                    "ip": row["serviceIp"],
                    "port": row["servicePort"],
                    "proto": row["serviceProto"],
                },
            ),
        )
        add_node(
            "VizWindow",
            base_viz_row(
                graph_id,
                window_id,
                f"Ventana\n{row['windowId']}",
                "Ventana temporal del caso critico.",
                generated_at,
                {
                    "windowId": row["windowId"],
                    "timeRange": f"{row['windowStart']} - {row['windowEnd']}",
                },
            ),
        )
        add_node(
            "VizPhase",
            base_viz_row(
                graph_id,
                phase_id,
                readable_phase(row["dominantAttackPhase"]),
                "Fase explicativa del caso critico.",
                generated_at,
                {
                    "phase": row["dominantAttackPhase"],
                },
            ),
        )
        rel_props = {"score": row["gnnAnomalyScore"], "label": row["dominantLabel"], "windowId": row["windowId"]}
        rels_source.append(base_viz_rel(graph_id, case_id, ip_id, generated_at, rel_props))
        rels_service.append(base_viz_rel(graph_id, case_id, service_id, generated_at, rel_props))
        rels_window.append(base_viz_rel(graph_id, case_id, window_id, generated_at, rel_props))
        rels_phase.append(base_viz_rel(graph_id, case_id, phase_id, generated_at, rel_props))

    for node_type, nodes in nodes_by_type.items():
        create_viz_nodes(session, node_type, nodes)
    create_viz_relationships(session, "VIZ_INVOLVES_SOURCE", rels_source)
    create_viz_relationships(session, "VIZ_INVOLVES_SERVICE", rels_service)
    create_viz_relationships(session, "VIZ_OCCURS_IN", rels_window)
    create_viz_relationships(session, "VIZ_HAS_PHASE", rels_phase)
    return finalize_visual_graph(session, graph_id, query)


def create_viz_dirb_pattern(session, anomaly_rows, generated_at):
    graph_id = "viz_dirb_pattern"
    title = "Patron visual DIRB"
    description = "Vista resumida del patron DIRB: origen, fase, ventanas representativas y servicio destino."
    query = "MATCH (a:VizNode)-[r]->(b:VizNode)\nWHERE a.graphId = 'viz_dirb_pattern'\nRETURN a, r, b;"

    reset_visual_graph(session, graph_id)
    dirb_rows = [
        row for row in anomaly_rows
        if row["dominantAttackPhase"] == "dirb" or "dirb" in row["dominantLabel"].lower()
    ]
    if not dirb_rows:
        return {
            "graphId": graph_id,
            "title": title,
            "description": description,
            "nodes": 0,
            "relationships": 0,
            "query": query,
            "generated": False,
            "reason": "No se encontraron anomalías DIRB.",
        }

    create_visual_graph_metadata(session, graph_id, title, description, generated_at)
    grouped = defaultdict(list)
    for row in dirb_rows:
        grouped[(row["srcIp"], row["serviceId"])].append(row)

    (_, _), selected_rows = sorted(
        grouped.items(),
        key=lambda item: (-len({row["windowId"] for row in item[1]}), -max(row["gnnAnomalyScore"] for row in item[1])),
    )[0]
    best = sorted(selected_rows, key=lambda row: -row["gnnAnomalyScore"])[0]
    representative = sorted(
        sorted(selected_rows, key=lambda row: -row["gnnAnomalyScore"])[:6],
        key=lambda row: (sort_key_time(row["windowStart"]), row["windowId"]),
    )

    ip_id = f"{graph_id}:ip:{normalize_id(best['srcIp'])}"
    service_id = f"{graph_id}:service:{normalize_id(best['serviceId'])}"
    phase_id = f"{graph_id}:phase:dirb"

    nodes_ip = [
        base_viz_row(
            graph_id,
            ip_id,
            f"Origen DIRB\n{best['srcIp']}",
            "IP origen del patron DIRB.",
            generated_at,
            {
                "ip": best["srcIp"],
                "role": best["srcRole"],
                "network": best["srcNetwork"],
                "score": best["gnnAnomalyScore"],
            },
        )
    ]
    nodes_phase = [
        base_viz_row(
            graph_id,
            phase_id,
            f"DIRB\n{len(selected_rows)} anomalías",
            "Fase/patron DIRB agregado.",
            generated_at,
            {
                "phase": "dirb",
                "anomalyCount": len(selected_rows),
                "score": best["gnnAnomalyScore"],
            },
        )
    ]
    nodes_service = [
        base_viz_row(
            graph_id,
            service_id,
            f"Servicio objetivo\n{best['serviceId']}",
            "Servicio destino del patron DIRB.",
            generated_at,
            {
                "serviceId": best["serviceId"],
                "ip": best["serviceIp"],
                "port": best["servicePort"],
                "proto": best["serviceProto"],
            },
        )
    ]
    nodes_windows = []
    rel_source = [base_viz_rel(graph_id, ip_id, phase_id, generated_at, {"score": best["gnnAnomalyScore"]})]
    rel_windows = []
    rel_targets = []
    for index, row in enumerate(representative, start=1):
        window_id = f"{graph_id}:window:{normalize_id(row['windowId'])}"
        nodes_windows.append(
            base_viz_row(
                graph_id,
                window_id,
                f"{index}. {row['windowId']}\nscore {format_score(row['gnnAnomalyScore'])}",
                "Ventana representativa del patron DIRB.",
                generated_at,
                {
                    "windowId": row["windowId"],
                    "timeRange": f"{row['windowStart']} - {row['windowEnd']}",
                    "score": row["gnnAnomalyScore"],
                    "flows": row["flows"],
                    "bytes": row["totalBytes"],
                },
            )
        )
        rel_windows.append(base_viz_rel(graph_id, phase_id, window_id, generated_at, {"order": index}))
        rel_targets.append(
            base_viz_rel(
                graph_id,
                window_id,
                service_id,
                generated_at,
                {
                    "score": row["gnnAnomalyScore"],
                    "flows": row["flows"],
                    "bytes": row["totalBytes"],
                },
            )
        )

    create_viz_nodes(session, "VizIp", nodes_ip)
    create_viz_nodes(session, "VizPhase", nodes_phase)
    create_viz_nodes(session, "VizService", nodes_service)
    create_viz_nodes(session, "VizWindow", nodes_windows)
    create_viz_relationships(session, "VIZ_SOURCE_OF", rel_source)
    create_viz_relationships(session, "VIZ_HAS_WINDOW", rel_windows)
    create_viz_relationships(session, "VIZ_TARGETS", rel_targets)
    graph = finalize_visual_graph(session, graph_id, query)
    graph["generated"] = True
    return graph


def create_viz_enterprise_topology(session, generated_at):
    graph_id = "viz_enterprise_topology"
    title = "Topologia de la red analizada"
    description = "Vista resumida de zonas, activos y servicios clasificados dentro del alcance empresarial."
    query = "MATCH (a:VizNode)-[r]->(b:VizNode)\nWHERE a.graphId = 'viz_enterprise_topology'\nRETURN a, r, b;"

    reset_visual_graph(session, graph_id)
    create_visual_graph_metadata(session, graph_id, title, description, generated_at)

    zones = run_query(
        session,
        """
        MATCH (z:NetworkZone)
        RETURN
          z.name AS zone,
          coalesce(z.protectedEnterpriseAssets, 0) AS protectedEnterpriseAssets,
          coalesce(z.knownScenarioAssets, 0) AS knownScenarioAssets,
          coalesce(z.candidateEnterpriseServices, z.enterpriseServiceCount, 0) AS serviceCount,
          coalesce(z.scannedPortEndpoints, 0) AS scannedPortEndpoints,
          coalesce(z.observedRelationships, 0) AS observedRelationships,
          coalesce(z.anomalyRelationships, 0) AS anomalyRelationships
        ORDER BY protectedEnterpriseAssets DESC, knownScenarioAssets DESC, serviceCount DESC, zone ASC
        LIMIT 12
        """,
    )
    if not zones:
        zones = run_query(
            session,
            """
            MATCH (d:Device)
            WITH coalesce(d.networkZone, d.scope, 'unknown_observed') AS zone, d
            RETURN zone,
                   sum(CASE WHEN coalesce(d.isProtectedEnterpriseAsset, false) THEN 1 ELSE 0 END) AS protectedEnterpriseAssets,
                   sum(CASE WHEN coalesce(d.isKnownScenarioAsset, false) THEN 1 ELSE 0 END) AS knownScenarioAssets,
                   0 AS serviceCount,
                   0 AS scannedPortEndpoints,
                   0 AS observedRelationships,
                   0 AS anomalyRelationships
            ORDER BY protectedEnterpriseAssets DESC, knownScenarioAssets DESC, zone ASC
            LIMIT 12
            """,
        )

    assets = run_query(
        session,
        """
        MATCH (d:Device)
        WHERE coalesce(d.isProtectedEnterpriseAsset, false) = true
           OR coalesce(d.isKnownScenarioAsset, false) = true
        OPTIONAL MATCH (d)-[r:OBSERVED_IN_WINDOW]->()
        WITH d, count(r) AS observedRelationships,
             sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelationships
        RETURN d.ip AS ip, coalesce(d.role, '') AS role,
               coalesce(d.assetScope, '') AS assetScope,
               coalesce(d.networkZone, d.scope, 'unknown_observed') AS zone,
               observedRelationships, anomalyRelationships
        ORDER BY observedRelationships DESC, anomalyRelationships DESC, ip ASC
        LIMIT 10
        """,
    )
    services = run_query(
        session,
        """
        MATCH (s:Service)
        WHERE coalesce(s.isCandidateEnterpriseService, false) = true
        OPTIONAL MATCH ()-[r:OBSERVED_IN_WINDOW]->(s)
        WITH s, count(r) AS observedRelationships,
             sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyRelationships
        RETURN s.id AS serviceId, coalesce(s.ip, '') AS ip, coalesce(s.port, 0) AS port,
               coalesce(s.proto, '') AS proto,
               coalesce(s.networkZone, s.serviceScope, 'unknown_service_endpoint') AS zone,
               observedRelationships, anomalyRelationships
        ORDER BY observedRelationships DESC, anomalyRelationships DESC, serviceId ASC
        LIMIT 10
        """,
    )

    zone_nodes = []
    ip_nodes = []
    service_nodes = []
    rel_assets = []
    rel_services = []
    for row in zones:
        zone = clean_text(row.get("zone"))
        zone_id = f"{graph_id}:zone:{normalize_id(zone)}"
        zone_nodes.append(
            base_viz_row(
                graph_id,
                zone_id,
                f"Zona\n{zone}\n{as_int(row.get('protectedEnterpriseAssets')) + as_int(row.get('knownScenarioAssets'))} activos",
                "Zona de red agregada por scope/networkZone.",
                generated_at,
                {
                    "zone": zone,
                    "networkZone": zone,
                    "protectedEnterpriseAssets": as_int(row.get("protectedEnterpriseAssets")),
                    "knownScenarioAssets": as_int(row.get("knownScenarioAssets")),
                    "deviceCount": as_int(row.get("protectedEnterpriseAssets")) + as_int(row.get("knownScenarioAssets")),
                    "serviceCount": as_int(row.get("serviceCount")),
                    "scannedPortEndpoints": as_int(row.get("scannedPortEndpoints")),
                    "observedRelationships": as_int(row.get("observedRelationships")),
                    "anomalyRelationships": as_int(row.get("anomalyRelationships")),
                },
            )
        )
    zone_ids = {clean_text(row.get("zone")): f"{graph_id}:zone:{normalize_id(clean_text(row.get('zone')))}" for row in zones}
    extra_zones = sorted(
        {
            clean_text(row.get("zone"))
            for row in [*assets, *services]
            if clean_text(row.get("zone")) not in zone_ids
        }
    )
    for zone in extra_zones:
        zone_ids[zone] = f"{graph_id}:zone:{normalize_id(zone)}"
        zone_nodes.append(
            base_viz_row(
                graph_id,
                zone_ids[zone],
                f"Zona\n{zone}",
                "Zona de red agregada por scope/networkZone.",
                generated_at,
                {"zone": zone, "networkZone": zone, "deviceCount": 0, "serviceCount": 0},
            )
        )
    for row in assets:
        zone = clean_text(row.get("zone"))
        zone_id = zone_ids.get(zone) or f"{graph_id}:zone:{normalize_id(zone)}"
        ip_id = f"{graph_id}:ip:{normalize_id(row.get('ip'))}"
        ip_nodes.append(
            base_viz_row(
                graph_id,
                ip_id,
                f"Activo\n{row.get('ip')}",
                "Activo protegido o conocido del escenario priorizado por actividad observada.",
                generated_at,
                {
                    "ip": row.get("ip"),
                    "role": row.get("role"),
                    "networkZone": zone,
                    "assetScope": row.get("assetScope"),
                    "observedRelationships": as_int(row.get("observedRelationships")),
                    "anomalyRelationships": as_int(row.get("anomalyRelationships")),
                },
            )
        )
        rel_assets.append(base_viz_rel(graph_id, zone_id, ip_id, generated_at, {"observedRelationships": as_int(row.get("observedRelationships"))}))
    for row in services:
        zone = clean_text(row.get("zone"))
        zone_id = zone_ids.get(zone) or f"{graph_id}:zone:{normalize_id(zone)}"
        service_id = f"{graph_id}:service:{normalize_id(row.get('serviceId'))}"
        service_nodes.append(
            base_viz_row(
                graph_id,
                service_id,
                f"Servicio candidato\n{row.get('serviceId')}",
                "Endpoint candidato a servicio real por recurrencia o actividad observada.",
                generated_at,
                {
                    "serviceId": row.get("serviceId"),
                    "ip": row.get("ip"),
                    "port": row.get("port"),
                    "proto": row.get("proto"),
                    "networkZone": zone,
                    "observedRelationships": as_int(row.get("observedRelationships")),
                    "anomalyRelationships": as_int(row.get("anomalyRelationships")),
                },
            )
        )
        rel_services.append(base_viz_rel(graph_id, zone_id, service_id, generated_at, {"observedRelationships": as_int(row.get("observedRelationships"))}))

    create_viz_nodes(session, "VizZone", zone_nodes)
    create_viz_nodes(session, "VizIp", ip_nodes)
    create_viz_nodes(session, "VizService", service_nodes)
    create_viz_relationships(session, "VIZ_HAS_ASSET", rel_assets)
    create_viz_relationships(session, "VIZ_EXPOSES_SERVICE", rel_services)
    return finalize_visual_graph(session, graph_id, query)


def create_viz_zone_anomaly_flow(session, generated_at):
    graph_id = "viz_zone_anomaly_flow"
    title = "Flujo anomalo agregado entre zonas"
    description = "Comunicaciones anomalas agregadas por scope/networkZone. No implica causalidad fuerte."
    query = "MATCH (a:VizNode)-[r]->(b:VizNode)\nWHERE a.graphId = 'viz_zone_anomaly_flow'\nRETURN a, r, b;"

    reset_visual_graph(session, graph_id)
    create_visual_graph_metadata(session, graph_id, title, description, generated_at)
    rows = run_query(
        session,
        """
        MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
        WHERE coalesce(r.gnnIsAnomaly, false) = true
        WITH
          coalesce(src.networkZone, src.scope, 'unknown_observed') AS srcZone,
          coalesce(svc.networkZone, svc.serviceScope, 'unknown_service_endpoint') AS dstZone,
          r,
          svc
        RETURN
          srcZone,
          dstZone,
          count(r) AS anomalyCount,
          max(r.gnnAnomalyScore) AS maxScore,
          avg(r.gnnAnomalyScore) AS meanScore,
          collect(DISTINCT coalesce(svc.port, r.dstPort, 0))[0..8] AS topPorts,
          collect(DISTINCT coalesce(svc.proto, r.proto, ''))[0..8] AS topProtocols
        ORDER BY anomalyCount DESC, maxScore DESC, srcZone ASC, dstZone ASC
        LIMIT 12
        """,
    )
    zone_names = sorted({clean_text(row.get("srcZone")) for row in rows} | {clean_text(row.get("dstZone")) for row in rows})
    nodes = [
        base_viz_row(
            graph_id,
            f"{graph_id}:zone:{normalize_id(zone)}",
            f"Zona\n{zone}",
            "Zona agregada por networkZone/scope.",
            generated_at,
            {"zone": zone, "networkZone": zone},
        )
        for zone in zone_names
    ]
    rels = [
        base_viz_rel(
            graph_id,
            f"{graph_id}:zone:{normalize_id(clean_text(row.get('srcZone')))}",
            f"{graph_id}:zone:{normalize_id(clean_text(row.get('dstZone')))}",
            generated_at,
            {
                "anomalyCount": as_int(row.get("anomalyCount")),
                "maxScore": as_float(row.get("maxScore")),
                "meanScore": as_float(row.get("meanScore")),
                "topPorts": row.get("topPorts") or [],
                "topProtocols": row.get("topProtocols") or [],
            },
        )
        for row in rows
    ]
    create_viz_nodes(session, "VizZone", nodes)
    create_viz_relationships(session, "VIZ_ZONE_FLOW", rels)
    return finalize_visual_graph(session, graph_id, query)


def create_viz_external_exposure_summary(session, generated_at):
    graph_id = "viz_external_exposure_summary"
    title = "Superficie externa observada"
    description = "Top contactos desde activos de la red analizada hacia endpoints externos observados."
    query = "MATCH (a:VizNode)-[r]->(b:VizNode)\nWHERE a.graphId = 'viz_external_exposure_summary'\nRETURN a, r, b;"

    reset_visual_graph(session, graph_id)
    create_visual_graph_metadata(session, graph_id, title, description, generated_at)
    rows = run_query(
        session,
        """
        MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
        WHERE (coalesce(src.isProtectedEnterpriseAsset, false) = true
            OR coalesce(src.isKnownScenarioAsset, false) = true)
          AND coalesce(svc.isExternalServiceEndpoint, false) = true
        RETURN
          src.ip AS srcIp,
          coalesce(src.role, '') AS srcRole,
          coalesce(src.networkZone, src.scope, 'unknown_observed') AS srcZone,
          svc.id AS serviceId,
          coalesce(svc.ip, '') AS serviceIp,
          coalesce(svc.port, r.dstPort, 0) AS port,
          coalesce(svc.proto, r.proto, '') AS proto,
          count(r) AS observedRelationships,
          sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
          max(r.gnnAnomalyScore) AS maxScore
        ORDER BY anomalyCount DESC, observedRelationships DESC, maxScore DESC, srcIp ASC, serviceId ASC
        LIMIT 12
        """,
    )
    ip_nodes = {}
    service_nodes = {}
    rels = []
    for row in rows:
        ip_id = f"{graph_id}:ip:{normalize_id(row.get('srcIp'))}"
        service_id = f"{graph_id}:service:{normalize_id(row.get('serviceId'))}"
        ip_nodes[ip_id] = base_viz_row(
            graph_id,
            ip_id,
            f"Activo\n{row.get('srcIp')}",
            "Activo empresarial con contacto externo observado.",
            generated_at,
            {
                "ip": row.get("srcIp"),
                "role": row.get("srcRole"),
                "networkZone": row.get("srcZone"),
            },
        )
        service_nodes[service_id] = base_viz_row(
            graph_id,
            service_id,
            f"Externo\n{row.get('serviceId')}",
            "Endpoint de servicio externo observado.",
            generated_at,
            {
                "serviceId": row.get("serviceId"),
                "ip": row.get("serviceIp"),
                "port": row.get("port"),
                "proto": row.get("proto"),
            },
        )
        rels.append(
            base_viz_rel(
                graph_id,
                ip_id,
                service_id,
                generated_at,
                {
                    "observedRelationships": as_int(row.get("observedRelationships")),
                    "anomalyCount": as_int(row.get("anomalyCount")),
                    "maxScore": as_float(row.get("maxScore")),
                },
            )
        )
    create_viz_nodes(session, "VizIp", list(ip_nodes.values()))
    create_viz_nodes(session, "VizService", list(service_nodes.values()))
    create_viz_relationships(session, "VIZ_EXTERNAL_CONTACT", rels)
    return finalize_visual_graph(session, graph_id, query)


def create_viz_scanned_ports_summary(session, generated_at):
    graph_id = "viz_scanned_ports_summary"
    title = "Puertos posiblemente escaneados"
    description = "Resumen agregado de endpoints clasificados como puertos observados por escaneo o fanout."
    query = "MATCH (a:VizNode)-[r]->(b:VizNode)\nWHERE a.graphId = 'viz_scanned_ports_summary'\nRETURN a, r, b;"

    reset_visual_graph(session, graph_id)
    rows = run_query(
        session,
        """
        MATCH ()-[r:OBSERVED_IN_WINDOW]->(s:Service)
        WHERE coalesce(s.isScannedPortEndpoint, false) = true
        WITH
          s,
          count(r) AS observedRelationships,
          count(DISTINCT r.windowId) AS observedWindows,
          sum(coalesce(r.flows, 0)) AS observedFlows,
          max(r.gnnAnomalyScore) AS maxScore,
          collect(DISTINCT r.dominantAttackPhase)[0..8] AS phases,
          collect(DISTINCT r.dominantLabel)[0..8] AS labels
        WITH
          coalesce(s.ip, '') AS targetIp,
          collect({
            serviceId: s.id,
            port: coalesce(s.port, 0),
            proto: coalesce(s.proto, ''),
            observedRelationships: observedRelationships,
            observedWindows: observedWindows,
            observedFlows: observedFlows,
            maxScore: maxScore,
            phases: phases,
            labels: labels
          }) AS endpoints,
          count(s) AS scannedPorts,
          sum(observedRelationships) AS observedRelationships,
          max(maxScore) AS maxScore
        WHERE targetIp <> ''
        RETURN targetIp, endpoints, scannedPorts, observedRelationships, maxScore
        ORDER BY scannedPorts DESC, maxScore DESC, targetIp ASC
        LIMIT 10
        """
    )
    if not rows:
        return {
            "graphId": graph_id,
            "title": title,
            "description": description,
            "nodes": 0,
            "relationships": 0,
            "query": query,
            "generated": False,
            "reason": "No se encontraron ScannedPortEndpoint.",
        }

    create_visual_graph_metadata(session, graph_id, title, description, generated_at)
    ip_nodes = []
    service_nodes = []
    rels = []
    for row in rows:
        target_ip = clean_text(row.get("targetIp"))
        ip_id = f"{graph_id}:ip:{normalize_id(target_ip)}"
        scanned_ports = as_int(row.get("scannedPorts"))
        ip_nodes.append(
            base_viz_row(
                graph_id,
                ip_id,
                f"Objetivo\n{target_ip}\n{scanned_ports} puertos",
                "IP objetivo con endpoints clasificados como posibles puertos escaneados.",
                generated_at,
                {
                    "ip": target_ip,
                    "scannedPortEndpoints": scanned_ports,
                    "observedRelationships": as_int(row.get("observedRelationships")),
                    "maxScore": as_float(row.get("maxScore")),
                },
            )
        )
        endpoints = sorted(
            row.get("endpoints") or [],
            key=lambda item: (-as_int(item.get("observedRelationships")), -as_float(item.get("maxScore")), clean_text(item.get("serviceId"))),
        )[:6]
        for endpoint in endpoints:
            service_id_value = clean_text(endpoint.get("serviceId"))
            service_id = f"{graph_id}:service:{normalize_id(service_id_value)}"
            service_nodes.append(
                base_viz_row(
                    graph_id,
                    service_id,
                    f"Puerto observado\n{service_id_value}",
                    "Endpoint de servicio marcado como posible puerto escaneado.",
                    generated_at,
                    {
                        "serviceId": service_id_value,
                        "port": endpoint.get("port"),
                        "proto": endpoint.get("proto"),
                        "observedWindows": as_int(endpoint.get("observedWindows")),
                        "observedFlows": as_int(endpoint.get("observedFlows")),
                        "observedRelationships": as_int(endpoint.get("observedRelationships")),
                        "maxScore": as_float(endpoint.get("maxScore")),
                        "phases": endpoint.get("phases") or [],
                        "labels": endpoint.get("labels") or [],
                    },
                )
            )
            rels.append(
                base_viz_rel(
                    graph_id,
                    ip_id,
                    service_id,
                    generated_at,
                    {
                        "observedRelationships": as_int(endpoint.get("observedRelationships")),
                        "observedWindows": as_int(endpoint.get("observedWindows")),
                        "maxScore": as_float(endpoint.get("maxScore")),
                    },
                )
            )

    create_viz_nodes(session, "VizIp", ip_nodes)
    create_viz_nodes(session, "VizService", service_nodes)
    create_viz_relationships(session, "VIZ_TARGETS_SCANNED_PORT", rels)
    graph = finalize_visual_graph(session, graph_id, query)
    graph["generated"] = True
    return graph


def get_first_attack_start(session):
    rows = run_query(
        session,
        """
        MATCH (w:TimeWindow)
        WITH w, CASE
          WHEN coalesce(w.isAttackWindow, false) = true
            OR coalesce(w.isAttackWindowBool, false) = true
            OR coalesce(w.hasKnownAttackTime, false) = true
            OR (
              w.dominantAttackPhase IS NOT NULL
              AND trim(toString(w.dominantAttackPhase)) <> ''
              AND toString(w.dominantAttackPhase) <> 'benign_time'
            )
          THEN true ELSE false
        END AS isAttackWindow
        WHERE isAttackWindow
        RETURN min(toString(w.start)) AS firstAttackStart
        """
    )
    return rows[0].get("firstAttackStart") if rows else None


def get_internal_employee_devices(session):
    return run_query(
        session,
        """
        MATCH (d:Device)
        WHERE toLower(coalesce(d.role, '')) STARTS WITH 'internal_employee_'
          AND coalesce(d.isExternalEndpoint, false) = false
          AND coalesce(d.isSpecialEndpoint, false) = false
          AND NOT d:ExternalEndpoint
          AND NOT d:SpecialEndpoint
        RETURN d.ip AS ip, d.role AS role, d.network AS network, d.networkZone AS networkZone
        ORDER BY role, ip
        """
    )


def collect_internal_communication_edges(session, mode, period, first_attack_start, min_total_bytes):
    rows = run_query(
        session,
        """
        MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)<-[:OFFERS]-(server:Device)
        MATCH (w:TimeWindow {windowId: r.windowId})
        WITH
          src,
          r,
          svc,
          server,
          w,
          toLower(coalesce(src.role, '')) AS srcRole,
          toLower(coalesce(server.role, '')) AS serverRole,
          toLower(coalesce(src.networkZone, src.network, '')) AS srcZone,
          toLower(coalesce(server.networkZone, server.network, '')) AS serverZone,
          toLower(coalesce(svc.networkZone, '')) AS serviceZone,
          CASE
            WHEN coalesce(w.isAttackWindow, false) = true
              OR coalesce(w.isAttackWindowBool, false) = true
              OR coalesce(w.hasKnownAttackTime, false) = true
              OR (
                w.dominantAttackPhase IS NOT NULL
                AND trim(toString(w.dominantAttackPhase)) <> ''
                AND toString(w.dominantAttackPhase) <> 'benign_time'
              )
            THEN true ELSE false
          END AS attackWindow
        WHERE
          coalesce(src.isExternalEndpoint, false) = false
          AND coalesce(src.isSpecialEndpoint, false) = false
          AND coalesce(server.isExternalEndpoint, false) = false
          AND coalesce(server.isSpecialEndpoint, false) = false
          AND coalesce(svc.isExternalService, false) = false
          AND coalesce(svc.isExternalServiceEndpoint, false) = false
          AND coalesce(svc.isSpecialService, false) = false
          AND coalesce(svc.isSpecialServiceEndpoint, false) = false
          AND NOT src:ExternalEndpoint
          AND NOT src:SpecialEndpoint
          AND NOT server:ExternalEndpoint
          AND NOT server:SpecialEndpoint
          AND NOT svc:ExternalServiceEndpoint
          AND NOT svc:SpecialServiceEndpoint
          AND srcZone IN ['intranet', 'internal', 'enterprise', 'corp', 'corporate', 'lan']
          AND serverZone IN ['intranet', 'internal', 'enterprise', 'corp', 'corporate', 'lan']
          AND (serviceZone = '' OR serviceZone IN ['intranet', 'internal', 'enterprise', 'corp', 'corporate', 'lan'])
          AND (
            (
              $mode = 'employees'
              AND srcRole STARTS WITH 'internal_employee_'
            )
            OR (
              $mode = 'enterprise'
              AND (
                src:EnterpriseAsset
                OR src:ProtectedEnterpriseAsset
                OR src:KnownScenarioAsset
                OR coalesce(src.isEnterpriseAsset, false) = true
                OR coalesce(src.isProtectedEnterpriseAsset, false) = true
                OR coalesce(src.isKnownScenarioAsset, false) = true
              )
            )
          )
          AND (
            server:EnterpriseAsset
            OR server:ProtectedEnterpriseAsset
            OR server:KnownScenarioAsset
            OR coalesce(server.isEnterpriseAsset, false) = true
            OR coalesce(server.isProtectedEnterpriseAsset, false) = true
            OR coalesce(server.isKnownScenarioAsset, false) = true
          )
          AND (
            $period = 'full_dataset'
            OR (
              $period = 'before_attack'
              AND ($firstAttackStart IS NULL OR toString(w.start) < $firstAttackStart)
              AND coalesce(r.maliciousFlows, 0) = 0
              AND coalesce(r.attackerFlows, 0) = 0
              AND attackWindow = false
            )
            OR (
              $period = 'during_attack'
              AND (
                attackWindow = true
                OR coalesce(r.maliciousFlows, 0) > 0
                OR coalesce(r.attackerFlows, 0) > 0
              )
            )
          )
        WITH
          src,
          svc,
          server,
          count(r) AS observedRelationships,
          sum(coalesce(r.totalBytes, 0)) AS totalBytes,
          sum(coalesce(r.totalPackets, 0)) AS totalPackets,
          sum(coalesce(r.flows, 0)) AS flows,
          count(DISTINCT r.windowId) AS windows,
          min(coalesce(r.firstSeen, toString(w.start))) AS firstSeen,
          max(coalesce(r.lastSeen, toString(w.end))) AS lastSeen,
          sum(CASE WHEN coalesce(r.gnnIsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
          max(coalesce(r.gnnAnomalyScore, 0.0)) AS maxAnomalyScore,
          avg(CASE WHEN r.gnnAnomalyScore IS NULL THEN null ELSE r.gnnAnomalyScore END) AS meanAnomalyScore,
          sum(coalesce(r.maliciousFlows, 0)) AS maliciousFlows,
          sum(coalesce(r.attackerFlows, 0)) AS attackerFlows,
          collect(DISTINCT coalesce(r.dominantAttackPhase, 'unknown'))[0..10] AS phases,
          collect(DISTINCT coalesce(r.dominantLabel, 'unknown'))[0..10] AS labels,
          collect(DISTINCT r.windowId)[0..20] AS sampleWindows,
          max(CASE
            WHEN coalesce(w.isAttackWindow, false) = true
              OR coalesce(w.isAttackWindowBool, false) = true
              OR coalesce(w.hasKnownAttackTime, false) = true
              OR (
                w.dominantAttackPhase IS NOT NULL
                AND trim(toString(w.dominantAttackPhase)) <> ''
                AND toString(w.dominantAttackPhase) <> 'benign_time'
              )
            THEN 1 ELSE 0
          END) AS hasAttackWindow,
          collect(DISTINCT coalesce(r.gnnModelType, r.gnnModelVersion, 'unknown'))[0..3] AS modelTypes
        WHERE totalBytes >= $minTotalBytes
        RETURN
          src.ip AS srcIp,
          src.role AS srcRole,
          src.network AS srcNetwork,
          src.networkZone AS srcNetworkZone,
          coalesce(src.isExternalEndpoint, false) AS srcIsExternal,
          coalesce(src.isSpecialEndpoint, false) AS srcIsSpecial,
          svc.id AS serviceId,
          svc.ip AS serviceIp,
          svc.port AS servicePort,
          svc.proto AS serviceProto,
          svc.serviceKind AS serviceKind,
          svc.serviceScope AS serviceScope,
          svc.networkZone AS serviceNetworkZone,
          server.ip AS serverIp,
          server.role AS serverRole,
          observedRelationships,
          totalBytes,
          totalPackets,
          flows,
          windows,
          firstSeen,
          lastSeen,
          anomalyCount,
          maxAnomalyScore,
          coalesce(meanAnomalyScore, 0.0) AS meanAnomalyScore,
          maliciousFlows,
          attackerFlows,
          phases,
          labels,
          sampleWindows,
          hasAttackWindow,
          modelTypes,
          CASE
            WHEN toLower(coalesce(src.role, '')) CONTAINS 'attacker'
              OR attackerFlows > 0
              OR (maliciousFlows > 0 AND hasAttackWindow > 0)
              OR (anomalyCount > 0 AND hasAttackWindow > 0)
            THEN true ELSE false
          END AS isInternalAttackerDevice
        ORDER BY totalBytes DESC, maxAnomalyScore DESC, srcIp ASC, serviceId ASC
        """,
        {
            "mode": mode,
            "period": period,
            "firstAttackStart": first_attack_start,
            "minTotalBytes": min_total_bytes,
        },
    )
    return rows


def edge_priority(row):
    return (
        1 if row.get("isInternalAttackerDevice") else 0,
        as_int(row.get("anomalyCount")),
        as_float(row.get("maxAnomalyScore")),
        as_float(row.get("totalBytes")),
    )


def select_internal_edges(rows, max_edges_per_graph, top_services_per_device, include_attacker_edges_always):
    by_source = defaultdict(list)
    for row in rows:
        by_source[clean_text(row.get("srcIp"))].append(row)

    selected = {}
    if include_attacker_edges_always:
        for row in rows:
            if row.get("isInternalAttackerDevice"):
                selected[f"{row.get('srcIp')}->{row.get('serviceId')}"] = row

    for src_ip, src_rows in by_source.items():
        ordered = sorted(src_rows, key=edge_priority, reverse=True)
        for row in ordered[:top_services_per_device]:
            selected[f"{row.get('srcIp')}->{row.get('serviceId')}"] = row

    ordered_selected = sorted(selected.values(), key=edge_priority, reverse=True)
    if len(ordered_selected) <= max_edges_per_graph:
        return ordered_selected

    attacker_edges = [
        row for row in ordered_selected
        if row.get("isInternalAttackerDevice") and include_attacker_edges_always
    ]
    final = {}
    for row in attacker_edges:
        final[f"{row.get('srcIp')}->{row.get('serviceId')}"] = row
    for row in ordered_selected:
        if len(final) >= max_edges_per_graph:
            break
        final.setdefault(f"{row.get('srcIp')}->{row.get('serviceId')}", row)
    return sorted(final.values(), key=edge_priority, reverse=True)


def internal_node_ids(graph_id, src_ip=None, service_id=None):
    if src_ip is not None:
        return f"{graph_id}:device:{normalize_id(src_ip)}"
    return f"{graph_id}:service:{normalize_id(service_id)}"


def build_internal_map_payload(spec, candidate_rows, selected_rows, before_lookup, before_services, generated_at, active_model_type):
    graph_id = spec["graphId"]
    device_nodes = {}
    service_nodes = {}
    edges = []

    for row in selected_rows:
        src_ip = clean_text(row.get("srcIp"))
        service_id = clean_text(row.get("serviceId"))
        relation_key = f"{src_ip}->{service_id}"
        device_id = internal_node_ids(graph_id, src_ip=src_ip)
        service_node_id = internal_node_ids(graph_id, service_id=service_id)
        is_attacker = bool(row.get("isInternalAttackerDevice"))
        role = clean_text(row.get("srcRole"), "")
        service_label = f"{clean_text(row.get('serviceIp'))}:{clean_text(row.get('servicePort'))}/{clean_text(row.get('serviceProto'))}"
        before = before_lookup.get(relation_key, {})
        bytes_before = as_int(before.get("totalBytes"))
        flows_before = as_int(before.get("flows"))
        bytes_during = as_int(row.get("totalBytes")) if spec["period"] == "during_attack" else 0
        flows_during = as_int(row.get("flows")) if spec["period"] == "during_attack" else 0
        bytes_delta = as_int(row.get("totalBytes")) - bytes_before
        bytes_ratio = None if bytes_before <= 0 else round(as_float(row.get("totalBytes")) / bytes_before, 4)
        relation_seen_before = relation_key in before_lookup
        service_seen_before = service_id in before_services
        total_bytes_human = human_bytes(row.get("totalBytes"))
        edge_tooltip = (
            f"Bytes: {total_bytes_human} | "
            f"Flows: {as_int(row.get('flows'))} | "
            f"Ventanas: {as_int(row.get('windows'))}"
        )

        device_nodes[device_id] = {
            "id": device_id,
            "label": src_ip,
            "caption": f"{'Device atacante' if is_attacker else 'Device'}\n{src_ip}",
            "displayLabel": src_ip,
            "description": "Device interno agregado para mapa de comunicaciones internas.",
            "ip": src_ip,
            "role": role,
            "network": clean_text(row.get("srcNetwork"), ""),
            "networkZone": clean_text(row.get("srcNetworkZone"), ""),
            "nodeKind": "internal_attacker_device" if is_attacker else "internal_device",
            "isInternalAttackerDevice": is_attacker,
            "isExternalEndpoint": False,
            "color": "#E53935" if is_attacker else "#FFD84A",
            "nodeColor": "#E53935" if is_attacker else "#FFD84A",
            "tooltip": f"Device interno: {src_ip} | role: {role or 'n/a'}",
            "title": f"Device interno: {src_ip} | role: {role or 'n/a'}",
            "mode": spec["mode"],
            "period": spec["period"],
        }
        service_nodes[service_node_id] = {
            "id": service_node_id,
            "label": service_label,
            "caption": f"Service\n{service_label}",
            "displayLabel": service_label,
            "description": "Service interno agregado consumido por dispositivos internos.",
            "serviceId": service_id,
            "ip": clean_text(row.get("serviceIp")),
            "port": as_int(row.get("servicePort")),
            "proto": clean_text(row.get("serviceProto")),
            "serviceKind": clean_text(row.get("serviceKind"), ""),
            "serviceScope": clean_text(row.get("serviceScope"), ""),
            "networkZone": clean_text(row.get("serviceNetworkZone"), ""),
            "serverIp": clean_text(row.get("serverIp"), ""),
            "serverRole": clean_text(row.get("serverRole"), ""),
            "nodeKind": "internal_service",
            "isExternalEndpoint": False,
            "color": "#2196F3",
            "nodeColor": "#2196F3",
            "tooltip": f"Service interno: {service_label} | serviceId: {service_id}",
            "title": f"Service interno: {service_label} | serviceId: {service_id}",
            "mode": spec["mode"],
            "period": spec["period"],
        }
        edge = {
            "source": device_id,
            "target": service_node_id,
            "relationKey": relation_key,
            "srcIp": src_ip,
            "serviceId": service_id,
            "mode": spec["mode"],
            "period": spec["period"],
            "totalBytes": as_int(row.get("totalBytes")),
            "totalBytesHuman": total_bytes_human,
            "totalPackets": as_int(row.get("totalPackets")),
            "flows": as_int(row.get("flows")),
            "windows": as_int(row.get("windows")),
            "firstSeen": clean_text(row.get("firstSeen"), ""),
            "lastSeen": clean_text(row.get("lastSeen"), ""),
            "anomalyCount": as_int(row.get("anomalyCount")),
            "maxAnomalyScore": as_float(row.get("maxAnomalyScore")),
            "meanAnomalyScore": as_float(row.get("meanAnomalyScore")),
            "maliciousFlows": as_int(row.get("maliciousFlows")),
            "attackerFlows": as_int(row.get("attackerFlows")),
            "activeModelType": clean_text((row.get("modelTypes") or [active_model_type])[0], active_model_type),
            "phases": row.get("phases") or [],
            "labels": row.get("labels") or [],
            "sampleWindows": row.get("sampleWindows") or [],
            "bytesBefore": bytes_before,
            "bytesDuring": bytes_during,
            "bytesDelta": bytes_delta,
            "bytesRatio": bytes_ratio,
            "flowsBefore": flows_before,
            "flowsDuring": flows_during,
            "newDuringAttack": spec["period"] == "during_attack" and not relation_seen_before,
            "newServiceDuringAttack": spec["period"] == "during_attack" and not service_seen_before,
            "relationSeenBefore": relation_seen_before,
            "serviceSeenBefore": service_seen_before,
            "edgeKind": "internal_communication",
            "caption": total_bytes_human,
            "label": total_bytes_human,
            "displayLabel": total_bytes_human,
            "tooltip": edge_tooltip,
            "title": edge_tooltip,
        }
        edges.append(edge)

    nodes = [
        {**node, "graphId": graph_id}
        for node in sorted(device_nodes.values(), key=lambda item: item["ip"])
    ] + [
        {**node, "graphId": graph_id}
        for node in sorted(service_nodes.values(), key=lambda item: item["serviceId"])
    ]

    internal_attacker_devices = sorted(
        {
            node["ip"] for node in device_nodes.values()
            if node.get("isInternalAttackerDevice")
        }
    )
    return {
        "status": "ok",
        "generatedAt": generated_at,
        "graphId": graph_id,
        "title": spec["title"],
        "description": spec["description"],
        "mode": spec["mode"],
        "period": spec["period"],
        "activeModelType": active_model_type,
        "candidateEdges": len(candidate_rows),
        "selectedEdges": len(edges),
        "nodeCount": len(nodes),
        "deviceCount": len(device_nodes),
        "serviceCount": len(service_nodes),
        "relationshipCount": len(edges),
        "internalAttackerDevices": internal_attacker_devices,
        "internalAttackerDeviceCount": len(internal_attacker_devices),
        "noExternalDevicesInInternalMaps": True,
        "noExternalServicesInInternalMaps": True,
        "nodes": nodes,
        "edges": edges,
        "query": (
            "MATCH p = (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)\n"
            f"WHERE a.graphId = '{graph_id}'\n"
            "RETURN p\n"
            "ORDER BY r.totalBytes DESC;"
        ),
        "validation": "INTERNAL COMMUNICATION MAP OK",
    }


def collect_internal_communication_maps(
    session,
    generated_at,
    active_model_type,
    max_edges_per_graph,
    top_services_per_device,
    min_total_bytes,
    include_attacker_edges_always,
):
    first_attack_start = get_first_attack_start(session)
    employee_devices = get_internal_employee_devices(session)
    maps = []
    before_context = {}

    for mode in ["employees", "enterprise"]:
        before_rows = collect_internal_communication_edges(
            session=session,
            mode=mode,
            period="before_attack",
            first_attack_start=first_attack_start,
            min_total_bytes=min_total_bytes,
        )
        before_context[mode] = {
            "lookup": {
                f"{row.get('srcIp')}->{row.get('serviceId')}": row
                for row in before_rows
            },
            "services": {clean_text(row.get("serviceId")) for row in before_rows},
        }

    for spec in INTERNAL_MAP_SPECS:
        candidate_rows = collect_internal_communication_edges(
            session=session,
            mode=spec["mode"],
            period=spec["period"],
            first_attack_start=first_attack_start,
            min_total_bytes=min_total_bytes,
        )
        selected_rows = select_internal_edges(
            rows=candidate_rows,
            max_edges_per_graph=max_edges_per_graph,
            top_services_per_device=top_services_per_device,
            include_attacker_edges_always=include_attacker_edges_always,
        )
        context = before_context[spec["mode"]]
        maps.append(
            build_internal_map_payload(
                spec=spec,
                candidate_rows=candidate_rows,
                selected_rows=selected_rows,
                before_lookup=context["lookup"],
                before_services=context["services"],
                generated_at=generated_at,
                active_model_type=active_model_type,
            )
        )

    return {
        "status": "ok",
        "generatedAt": generated_at,
        "firstAttackStart": first_attack_start,
        "activeModelType": active_model_type,
        "internalEmployeeDeviceCount": len(employee_devices),
        "internalEmployeeDevices": employee_devices,
        "internalCommunicationMapsGenerated": len(maps),
        "maps": maps,
        "validation": "INTERNAL COMMUNICATION MAPS OK",
    }


def write_internal_viz_graphs_to_neo4j(session, internal_maps):
    create_visual_constraints(session)
    visual_graphs = []
    for item in internal_maps.get("maps", []):
        graph_id = item["graphId"]
        reset_visual_graph(session, graph_id)
        create_visual_graph_metadata(
            session=session,
            graph_id=graph_id,
            title=item["title"],
            description=item["description"],
            generated_at=item["generatedAt"],
        )

        device_rows = []
        attacker_device_rows = []
        service_rows = []
        for node in item["nodes"]:
            label = node["label"]
            properties = {key: value for key, value in node.items() if key not in {"id", "label", "description"}}
            row = base_viz_row(
                graph_id=graph_id,
                node_id=node["id"],
                label=label,
                description=node["description"],
                generated_at=item["generatedAt"],
                properties=properties,
            )
            if node["nodeKind"] == "internal_service":
                service_rows.append(row)
            elif node.get("isInternalAttackerDevice"):
                attacker_device_rows.append(row)
            else:
                device_rows.append(row)

        rel_rows = [
            base_viz_rel(
                graph_id=graph_id,
                source=edge["source"],
                target=edge["target"],
                generated_at=item["generatedAt"],
                properties={key: value for key, value in edge.items() if key not in {"source", "target"}},
            )
            for edge in item["edges"]
        ]

        create_viz_nodes(session, "VizInternalDevice", device_rows)
        create_viz_nodes(session, "VizInternalAttackerDevice", attacker_device_rows)
        create_viz_nodes(session, "VizInternalService", service_rows)
        if attacker_device_rows:
            session.run(
                """
                MATCH (n:VizInternalAttackerDevice)
                WHERE n.graphId = $graphId
                SET n:VizInternalDevice
                """,
                graphId=graph_id,
            ).consume()
        create_viz_relationships(session, "VIZ_CONSUMES_INTERNAL", rel_rows)
        graph = finalize_visual_graph(session, graph_id, item["query"])
        session.run(
            """
            MATCH (g:VizGraph {id: $graphId})
            SET g += $properties
            """,
            graphId=graph_id,
            properties={
                "mode": item["mode"],
                "period": item["period"],
                "activeModelType": item["activeModelType"],
                "candidateEdges": item["candidateEdges"],
                "selectedEdges": item["selectedEdges"],
                "deviceCount": item["deviceCount"],
                "serviceCount": item["serviceCount"],
                "internalAttackerDeviceCount": item["internalAttackerDeviceCount"],
                "noExternalDevicesInInternalMaps": item["noExternalDevicesInInternalMaps"],
                "noExternalServicesInInternalMaps": item["noExternalServicesInInternalMaps"],
                "validation": item["validation"],
            },
        ).consume()
        graph.update(
            {
                "mode": item["mode"],
                "period": item["period"],
                "activeModelType": item["activeModelType"],
                "candidateEdges": item["candidateEdges"],
                "selectedEdges": item["selectedEdges"],
                "deviceCount": item["deviceCount"],
                "serviceCount": item["serviceCount"],
                "internalAttackerDeviceCount": item["internalAttackerDeviceCount"],
                "validation": item["validation"],
            }
        )
        visual_graphs.append(graph)
    return visual_graphs


def validate_internal_viz_graphs(session):
    external = run_query(
        session,
        """
        MATCH (n:VizNode)
        WHERE n.graphId STARTS WITH 'viz_internal_'
        RETURN
          count(n) AS totalVizNodes,
          sum(CASE
            WHEN coalesce(n.isExternalEndpoint, false) = true
              OR coalesce(n.nodeKind, '') CONTAINS 'external'
            THEN 1 ELSE 0
          END) AS externalVizNodes
        """
    )[0]
    rels = run_query(
        session,
        """
        MATCH (a:VizNode)-[r:VIZ_CONSUMES_INTERNAL]->(b:VizNode)
        WHERE a.graphId STARTS WITH 'viz_internal_'
        RETURN
          count(r) AS relationships,
          sum(CASE
            WHEN a:VizInternalDevice OR a:VizInternalAttackerDevice THEN 0 ELSE 1
          END) AS invalidSources,
          sum(CASE
            WHEN b:VizInternalService THEN 0 ELSE 1
          END) AS invalidTargets
        """
    )[0]
    attackers = run_query(
        session,
        """
        MATCH (n:VizInternalAttackerDevice)
        WHERE n.graphId STARTS WITH 'viz_internal_'
        RETURN count(DISTINCT n.ip) AS internalAttackerDevices, collect(DISTINCT n.ip)[0..20] AS ips
        """
    )[0]
    return {
        "totalVizNodes": as_int(external.get("totalVizNodes")),
        "externalVizNodes": as_int(external.get("externalVizNodes")),
        "relationships": as_int(rels.get("relationships")),
        "invalidSources": as_int(rels.get("invalidSources")),
        "invalidTargets": as_int(rels.get("invalidTargets")),
        "internalAttackerDeviceCount": as_int(attackers.get("internalAttackerDevices")),
        "internalAttackerDeviceIps": attackers.get("ips") or [],
        "noExternalDevicesInInternalMaps": as_int(external.get("externalVizNodes")) == 0,
        "noExternalServicesInInternalMaps": as_int(external.get("externalVizNodes")) == 0,
        "onlyDeviceToServiceRelationships": as_int(rels.get("invalidSources")) == 0 and as_int(rels.get("invalidTargets")) == 0,
    }


def export_internal_communication_json(internal_maps, neo4j_validation=None):
    output_files = {}
    for item in internal_maps.get("maps", []):
        path = INTERNAL_MAP_FILES[item["graphId"]]
        write_json(path, item)
        output_files[item["graphId"]] = file_info(path)

    all_attacker_ips = sorted({
        ip
        for item in internal_maps.get("maps", [])
        for ip in item.get("internalAttackerDevices", [])
    })
    relationship_counts = {
        item["graphId"]: item["relationshipCount"]
        for item in internal_maps.get("maps", [])
    }
    node_counts = {
        item["graphId"]: item["nodeCount"]
        for item in internal_maps.get("maps", [])
    }
    summary = {
        "status": "ok",
        "generatedAt": internal_maps.get("generatedAt"),
        "firstAttackStart": internal_maps.get("firstAttackStart"),
        "activeModelType": internal_maps.get("activeModelType"),
        "internalCommunicationMapsGenerated": internal_maps.get("internalCommunicationMapsGenerated", 0),
        "internalEmployeeDeviceCount": internal_maps.get("internalEmployeeDeviceCount", 0),
        "internalEmployeeDevices": internal_maps.get("internalEmployeeDevices", []),
        "internalAttackerDeviceCount": len(all_attacker_ips),
        "internalAttackerDeviceIps": all_attacker_ips,
        "noExternalDevicesInInternalMaps": True,
        "noExternalServicesInInternalMaps": True,
        "onlyDeviceToServiceRelationships": True,
        "mapNodeCounts": node_counts,
        "mapRelationshipCounts": relationship_counts,
        "maps": [
            {
                "graphId": item["graphId"],
                "title": item["title"],
                "mode": item["mode"],
                "period": item["period"],
                "nodes": item["nodeCount"],
                "relationships": item["relationshipCount"],
                "candidateEdges": item["candidateEdges"],
                "selectedEdges": item["selectedEdges"],
                "deviceCount": item["deviceCount"],
                "serviceCount": item["serviceCount"],
                "internalAttackerDeviceCount": item["internalAttackerDeviceCount"],
                "query": item["query"],
                "json": str(INTERNAL_MAP_FILES[item["graphId"]]),
            }
            for item in internal_maps.get("maps", [])
        ],
        "outputFiles": output_files,
        "neo4jValidation": neo4j_validation or {},
        "warning": (
            "No se detecto ningun Device interno atacante en los mapas internos."
            if len(all_attacker_ips) == 0
            else ""
        ),
        "validation": internal_maps.get("validation", "INTERNAL COMMUNICATION MAPS OK"),
    }
    if neo4j_validation:
        summary["internalAttackerDeviceCount"] = neo4j_validation.get("internalAttackerDeviceCount", summary["internalAttackerDeviceCount"])
        summary["internalAttackerDeviceIps"] = neo4j_validation.get("internalAttackerDeviceIps", summary["internalAttackerDeviceIps"])
        summary["noExternalDevicesInInternalMaps"] = neo4j_validation.get("noExternalDevicesInInternalMaps", True)
        summary["noExternalServicesInInternalMaps"] = neo4j_validation.get("noExternalServicesInInternalMaps", True)
        summary["onlyDeviceToServiceRelationships"] = neo4j_validation.get("onlyDeviceToServiceRelationships", True)
    write_json(INTERNAL_MAPS_SUMMARY_JSON, summary)
    summary["outputFiles"]["internal_communication_maps_summary"] = file_info(INTERNAL_MAPS_SUMMARY_JSON)
    write_json(INTERNAL_MAPS_SUMMARY_JSON, summary)
    return summary


def collect_scenario_communication_edges(session, period, first_attack_start, known_ips):
    return run_query(
        session,
        """
        MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
        MATCH (w:TimeWindow {windowId: r.windowId})
        OPTIONAL MATCH (server:Device {ip: svc.ip})
        WITH
          src,
          r,
          svc,
          server,
          w,
          CASE
            WHEN coalesce(w.isAttackWindow, false) = true
              OR coalesce(w.isAttackWindowBool, false) = true
              OR coalesce(w.hasKnownAttackTime, false) = true
              OR (
                w.dominantAttackPhase IS NOT NULL
                AND trim(toString(w.dominantAttackPhase)) <> ''
                AND toString(w.dominantAttackPhase) <> 'benign_time'
              )
            THEN true ELSE false
          END AS attackWindow
        WHERE src.ip IN $knownIps
          AND svc.ip IN $knownIps
          AND (
            $period = 'full_dataset'
            OR (
              $period = 'before_attack'
              AND ($firstAttackStart IS NULL OR toString(w.start) < $firstAttackStart)
              AND coalesce(r.maliciousFlows, 0) = 0
              AND coalesce(r.attackerFlows, 0) = 0
              AND attackWindow = false
            )
            OR (
              $period IN ['during_attack', 'attacker_focus', 'attack_path', 'scans']
              AND (
                attackWindow = true
                OR coalesce(r.maliciousFlows, 0) > 0
                OR coalesce(r.attackerFlows, 0) > 0
              )
            )
          )
        WITH
          src,
          svc,
          server,
          count(r) AS observedRelationships,
          sum(coalesce(r.totalBytes, 0)) AS totalBytes,
          sum(coalesce(r.totalPackets, 0)) AS totalPackets,
          sum(coalesce(r.flows, 0)) AS flows,
          count(DISTINCT r.windowId) AS windows,
          min(coalesce(r.firstSeen, toString(w.start))) AS firstSeen,
          max(coalesce(r.lastSeen, toString(w.end))) AS lastSeen,
          sum(CASE WHEN coalesce(r.gnnIsAnomaly, r.pygGnnV2IsAnomaly, false) = true THEN 1 ELSE 0 END) AS anomalyCount,
          max(coalesce(r.gnnAnomalyScore, r.pygGnnV2AnomalyScore, r.pygGnnAnomalyScore, r.baselineAnomalyScore, 0.0)) AS maxAnomalyScore,
          avg(CASE
            WHEN coalesce(r.gnnAnomalyScore, r.pygGnnV2AnomalyScore, r.pygGnnAnomalyScore, r.baselineAnomalyScore) IS NULL
            THEN null
            ELSE coalesce(r.gnnAnomalyScore, r.pygGnnV2AnomalyScore, r.pygGnnAnomalyScore, r.baselineAnomalyScore)
          END) AS meanAnomalyScore,
          sum(coalesce(r.maliciousFlows, 0)) AS maliciousFlows,
          sum(coalesce(r.attackerFlows, 0)) AS attackerFlows,
          collect(DISTINCT coalesce(r.dominantAttackPhase, w.dominantAttackPhase, 'unknown'))[0..12] AS phases,
          collect(DISTINCT coalesce(r.dominantLabel, 'unknown'))[0..12] AS labels,
          collect(DISTINCT r.windowId)[0..25] AS sampleWindows,
          collect(DISTINCT coalesce(r.gnnModelType, r.pygGnnV2ModelType, r.gnnModelVersion, 'unknown'))[0..4] AS modelTypes
        RETURN
          src.ip AS srcIp,
          src.role AS srcRole,
          src.network AS srcNetwork,
          src.networkZone AS srcNetworkZone,
          svc.id AS serviceId,
          svc.ip AS serviceIp,
          svc.port AS servicePort,
          svc.proto AS serviceProto,
          coalesce(server.role, '') AS serviceRole,
          coalesce(server.network, svc.networkZone, '') AS serviceNetwork,
          coalesce(server.networkZone, svc.networkZone, '') AS serviceNetworkZone,
          svc.serviceKind AS serviceKind,
          svc.serviceScope AS serviceScope,
          observedRelationships,
          totalBytes,
          totalPackets,
          flows,
          windows,
          firstSeen,
          lastSeen,
          anomalyCount,
          maxAnomalyScore,
          coalesce(meanAnomalyScore, 0.0) AS meanAnomalyScore,
          maliciousFlows,
          attackerFlows,
          phases,
          labels,
          sampleWindows,
          modelTypes
        ORDER BY totalBytes DESC, flows DESC, maxAnomalyScore DESC, srcIp ASC, serviceId ASC
        """,
        {
            "period": period,
            "firstAttackStart": first_attack_start,
            "knownIps": known_ips,
        },
    )


def scenario_relation_key(row):
    return f"{clean_text(row.get('srcIp'))}->{clean_text(row.get('serviceId'))}"


def scenario_is_attacker_row(row):
    return clean_text(row.get("srcIp"), "") == ATTACKER_IP or clean_text(row.get("serviceIp"), "") == ATTACKER_IP


def scenario_important_path_row(row):
    roles = {
        clean_text(row.get("srcRole"), "").lower(),
        scenario_role(row.get("srcIp"), "").lower(),
        clean_text(row.get("serviceRole"), "").lower(),
        scenario_role(row.get("serviceIp"), "").lower(),
    }
    important = {
        "attacker_0",
        "vpn",
        "inet-firewall",
        "webserver",
        "intranet_server",
        "internal_share",
        "inet-dns",
        "mail",
        "cloud_share",
    }
    return bool(roles & important)


def scenario_edge_priority(row, spec, before_lookup, before_services):
    relation_seen_before = scenario_relation_key(row) in before_lookup
    service_seen_before = clean_text(row.get("serviceId")) in before_services
    attacker = 1 if scenario_is_attacker_row(row) else 0
    attacker_flows = as_int(row.get("attackerFlows"))
    malicious_flows = as_int(row.get("maliciousFlows"))
    anomaly_count = as_int(row.get("anomalyCount"))
    max_score = as_float(row.get("maxAnomalyScore"))
    total_bytes = as_float(row.get("totalBytes"))
    flows = as_int(row.get("flows"))
    new_relation = 0 if relation_seen_before else 1
    new_service = 0 if service_seen_before else 1
    scan = 1 if has_scan_phase(row) else 0
    selector = spec.get("selector")
    if selector == "scans":
        return (attacker, new_relation, new_service, scan, attacker_flows + malicious_flows, anomaly_count, flows, max_score, total_bytes)
    if selector == "attacker":
        return (attacker, attacker_flows + malicious_flows, anomaly_count, max_score, total_bytes, flows)
    if selector == "attack_path":
        return (1 if scenario_important_path_row(row) else 0, attacker, attacker_flows + malicious_flows, anomaly_count, max_score, total_bytes, flows)
    if spec.get("period") == "during_attack":
        return (attacker, attacker_flows + malicious_flows, anomaly_count, new_relation, new_service, max_score, total_bytes, flows)
    return (total_bytes, flows, anomaly_count, max_score)


def filter_scenario_rows(spec, rows, before_lookup, before_services, include_zero_byte_scans, include_attacker):
    selector = spec.get("selector")
    filtered = []
    for row in rows:
        relation_seen_before = scenario_relation_key(row) in before_lookup
        service_seen_before = clean_text(row.get("serviceId")) in before_services
        attacker = scenario_is_attacker_row(row)
        scan = has_scan_phase(row)
        important = (
            as_int(row.get("attackerFlows")) > 0
            or as_int(row.get("maliciousFlows")) > 0
            or as_int(row.get("anomalyCount")) > 0
            or attacker
        )
        if selector == "attacker" and not attacker:
            continue
        if selector == "attack_path" and not (scenario_important_path_row(row) and important):
            continue
        if selector == "scans":
            if not (
                (include_zero_byte_scans and (scan or as_int(row.get("totalBytes")) == 0))
                or important
                or not relation_seen_before
                or not service_seen_before
            ):
                continue
        if not include_attacker and attacker:
            continue
        filtered.append(row)
    return filtered


def select_scenario_edges(spec, rows, before_lookup, before_services, max_edges_per_graph, include_zero_byte_scans, include_attacker):
    effective_max_edges = min(max_edges_per_graph, 40) if spec.get("selector") == "attack_path" else max_edges_per_graph
    filtered = filter_scenario_rows(
        spec=spec,
        rows=rows,
        before_lookup=before_lookup,
        before_services=before_services,
        include_zero_byte_scans=include_zero_byte_scans,
        include_attacker=include_attacker,
    )
    selected = {}

    for row in filtered:
        if scenario_is_attacker_row(row) or as_int(row.get("attackerFlows")) > 0 or as_int(row.get("maliciousFlows")) > 0:
            selected[scenario_relation_key(row)] = row

    by_pair = defaultdict(list)
    for row in filtered:
        by_pair[(scenario_network(row.get("srcIp")), scenario_network(row.get("serviceIp")))].append(row)
    for pair_rows in by_pair.values():
        ordered = sorted(
            pair_rows,
            key=lambda item: scenario_edge_priority(item, spec, before_lookup, before_services),
            reverse=True,
        )
        for row in ordered[:5]:
            selected.setdefault(scenario_relation_key(row), row)

    ordered_all = sorted(
        filtered,
        key=lambda item: scenario_edge_priority(item, spec, before_lookup, before_services),
        reverse=True,
    )
    for row in ordered_all:
        if len(selected) >= effective_max_edges:
            break
        selected.setdefault(scenario_relation_key(row), row)

    ordered_selected = sorted(
        selected.values(),
        key=lambda item: scenario_edge_priority(item, spec, before_lookup, before_services),
        reverse=True,
    )
    return ordered_selected[:effective_max_edges]


def scenario_node_ids(graph_id, src_ip=None, service_id=None):
    if src_ip is not None:
        return f"{graph_id}:device:{normalize_id(src_ip)}"
    return f"{graph_id}:service:{normalize_id(service_id)}"


def build_scenario_map_payload(spec, candidate_rows, selected_rows, before_lookup, before_services, generated_at, active_model_type):
    graph_id = spec["graphId"]
    device_nodes = {}
    service_nodes = {}
    edges = []

    for row in selected_rows:
        src_ip = clean_text(row.get("srcIp"))
        service_ip = clean_text(row.get("serviceIp"))
        service_id = clean_text(row.get("serviceId"))
        service_label = service_endpoint_label(service_ip, row.get("servicePort"), row.get("serviceProto"))
        device_id = scenario_node_ids(graph_id, src_ip=src_ip)
        service_node_id = scenario_node_ids(graph_id, service_id=service_id)
        relation_key = scenario_relation_key(row)
        before = before_lookup.get(relation_key, {})
        bytes_before = as_int(before.get("totalBytes"))
        flows_before = as_int(before.get("flows"))
        during_like = spec["period"] in {"during_attack", "attacker_focus", "attack_path", "scans"}
        relation_seen_before = relation_key in before_lookup
        service_seen_before = service_id in before_services
        caption = scenario_edge_caption(row)
        src_role = scenario_role(src_ip, clean_text(row.get("srcRole"), "unknown"))
        service_role = scenario_role(service_ip, clean_text(row.get("serviceRole"), "unknown"))
        src_network = scenario_network(src_ip, clean_text(row.get("srcNetwork"), "unknown"))
        service_network = scenario_network(service_ip, clean_text(row.get("serviceNetwork"), "unknown"))
        is_attacker = src_ip == ATTACKER_IP or src_role == "attacker_0"
        edge_tooltip = (
            f"Bytes: {human_bytes(row.get('totalBytes'))} | "
            f"Flows: {as_int(row.get('flows'))} | "
            f"Ventanas: {as_int(row.get('windows'))} | "
            f"Fases: {', '.join(phase_values(row.get('phases'))[:4]) or 'n/a'} | "
            f"Score max: {format_score(row.get('maxAnomalyScore'))}"
        )

        device_nodes[device_id] = {
            "id": device_id,
            "label": src_role if src_role != "unknown" else src_ip,
            "caption": f"D\n{src_role if src_role != 'unknown' else 'device'}\n{src_ip}",
            "displayLabel": f"{src_role}\n{src_ip}" if src_role != "unknown" else src_ip,
            "description": "Device conocido del escenario AIT/FOX filtrado por allowlist.",
            "ip": src_ip,
            "role": src_role,
            "network": src_network,
            "networkZone": scenario_network(src_ip, clean_text(row.get("srcNetworkZone"), src_network)),
            "nodeKind": "scenario_attacker_device" if is_attacker else "scenario_device",
            "isScenarioAttackerDevice": is_attacker,
            "isKnownScenarioAsset": True,
            "isExternalEndpoint": False,
            "isExternalMassIp": False,
            "color": scenario_color(src_ip, src_network, is_attacker),
            "nodeColor": scenario_color(src_ip, src_network, is_attacker),
            "tooltip": f"Device escenario: {src_role} | {src_ip} | network={src_network}",
            "title": f"Device escenario: {src_role} | {src_ip} | network={src_network}",
            "mode": spec["mode"],
            "period": spec["period"],
        }
        service_nodes[service_node_id] = {
            "id": service_node_id,
            "label": service_label,
            "caption": f"S\n{service_label}",
            "displayLabel": service_label,
            "description": "Service conocido del escenario AIT/FOX filtrado por allowlist.",
            "serviceId": service_id,
            "ip": service_ip,
            "role": service_role,
            "port": as_int(row.get("servicePort")),
            "proto": clean_text(row.get("serviceProto")),
            "network": service_network,
            "networkZone": scenario_network(service_ip, clean_text(row.get("serviceNetworkZone"), service_network)),
            "serviceKind": clean_text(row.get("serviceKind"), ""),
            "serviceScope": clean_text(row.get("serviceScope"), ""),
            "nodeKind": "scenario_service",
            "isKnownScenarioAsset": True,
            "isExternalEndpoint": False,
            "isExternalMassIp": False,
            "color": scenario_color(service_ip, service_network, service_ip == ATTACKER_IP),
            "nodeColor": scenario_color(service_ip, service_network, service_ip == ATTACKER_IP),
            "serviceBorderColor": "#0D47A1",
            "tooltip": f"Service escenario: {service_label} | role={service_role} | network={service_network}",
            "title": f"Service escenario: {service_label} | role={service_role} | network={service_network}",
            "mode": spec["mode"],
            "period": spec["period"],
        }
        total_bytes = as_int(row.get("totalBytes"))
        bytes_delta = total_bytes - bytes_before
        bytes_ratio = None if bytes_before <= 0 else round(as_float(total_bytes) / bytes_before, 4)
        edge_color = "#E53935" if (
            as_int(row.get("attackerFlows")) > 0
            or as_int(row.get("maliciousFlows")) > 0
            or as_int(row.get("anomalyCount")) > 0
        ) else ("#FB8C00" if during_like and not relation_seen_before else "#B0B0B0")
        edges.append(
            {
                "source": device_id,
                "target": service_node_id,
                "relationKey": relation_key,
                "srcIp": src_ip,
                "srcRole": src_role,
                "srcNetwork": src_network,
                "serviceId": service_id,
                "serviceIp": service_ip,
                "serviceRole": service_role,
                "serviceNetwork": service_network,
                "port": as_int(row.get("servicePort")),
                "proto": clean_text(row.get("serviceProto")),
                "mode": spec["mode"],
                "period": spec["period"],
                "totalBytes": total_bytes,
                "totalBytesHuman": human_bytes(total_bytes),
                "totalPackets": as_int(row.get("totalPackets")),
                "flows": as_int(row.get("flows")),
                "windows": as_int(row.get("windows")),
                "firstSeen": clean_text(row.get("firstSeen"), ""),
                "lastSeen": clean_text(row.get("lastSeen"), ""),
                "attackerFlows": as_int(row.get("attackerFlows")),
                "maliciousFlows": as_int(row.get("maliciousFlows")),
                "anomalyCount": as_int(row.get("anomalyCount")),
                "maxAnomalyScore": as_float(row.get("maxAnomalyScore")),
                "meanAnomalyScore": as_float(row.get("meanAnomalyScore")),
                "phases": phase_values(row.get("phases")),
                "labels": phase_values(row.get("labels")),
                "sampleWindows": row.get("sampleWindows") or [],
                "newDuringAttack": during_like and not relation_seen_before,
                "serviceSeenBefore": service_seen_before,
                "relationSeenBefore": relation_seen_before,
                "bytesBefore": bytes_before,
                "bytesDuring": total_bytes if during_like else 0,
                "bytesDelta": bytes_delta,
                "bytesRatio": bytes_ratio,
                "flowsBefore": flows_before,
                "flowsDuring": as_int(row.get("flows")) if during_like else 0,
                "activeModelType": clean_text((row.get("modelTypes") or [active_model_type])[0], active_model_type),
                "edgeKind": "scenario_communication",
                "edgeColor": edge_color,
                "caption": caption,
                "label": caption,
                "displayLabel": caption,
                "tooltip": edge_tooltip,
                "title": edge_tooltip,
            }
        )

    nodes = [
        {**node, "graphId": graph_id}
        for node in sorted(device_nodes.values(), key=lambda item: (item["network"], item["role"], item["ip"]))
    ] + [
        {**node, "graphId": graph_id}
        for node in sorted(service_nodes.values(), key=lambda item: (item["network"], item["serviceId"]))
    ]
    attacker_included = any(node.get("isScenarioAttackerDevice") for node in device_nodes.values()) or any(
        node.get("ip") == ATTACKER_IP for node in service_nodes.values()
    )
    networks_included = sorted({
        clean_text(node.get("network"), "unknown")
        for node in list(device_nodes.values()) + list(service_nodes.values())
    })
    missing_warning = ""
    if not edges:
        missing_warning = "No se encontraron relaciones observadas para este mapa con la allowlist actual."

    return {
        "status": "ok",
        "generatedAt": generated_at,
        "graphId": graph_id,
        "title": spec["title"],
        "description": spec["description"],
        "mode": spec["mode"],
        "period": spec["period"],
        "selector": spec["selector"],
        "activeModelType": active_model_type,
        "knownScenarioIpsCount": len(KNOWN_SCENARIO_ASSETS),
        "attackerIp": ATTACKER_IP,
        "attackerIncluded": attacker_included,
        "networksIncluded": networks_included,
        "externalMassIpsExcluded": True,
        "candidateEdges": len(candidate_rows),
        "selectedEdges": len(edges),
        "nodeCount": len(nodes),
        "deviceCount": len(device_nodes),
        "serviceCount": len(service_nodes),
        "relationshipCount": len(edges),
        "nodes": nodes,
        "edges": edges,
        "warning": missing_warning,
        "query": (
            "MATCH p = (a:VizNode)-[r:VIZ_SCENARIO_COMMUNICATES]->(b:VizNode)\n"
            f"WHERE a.graphId = '{graph_id}'\n"
            "RETURN p\n"
            "ORDER BY r.totalBytes DESC, r.flows DESC;"
        ),
        "validation": "SCENARIO COMMUNICATION MAP OK",
    }


def collect_scenario_communication_maps(
    session,
    generated_at,
    active_model_type,
    max_edges_per_graph,
    include_zero_byte_scans,
    include_attacker,
):
    first_attack_start = get_first_attack_start(session)
    known_ips = known_scenario_ips()
    before_rows = collect_scenario_communication_edges(
        session=session,
        period="before_attack",
        first_attack_start=first_attack_start,
        known_ips=known_ips,
    )
    before_lookup = {scenario_relation_key(row): row for row in before_rows}
    before_services = {clean_text(row.get("serviceId")) for row in before_rows}
    maps = []
    for spec in SCENARIO_MAP_SPECS:
        query_period = "during_attack" if spec["period"] in {"attacker_focus", "attack_path", "scans"} else spec["period"]
        candidate_rows = collect_scenario_communication_edges(
            session=session,
            period=query_period,
            first_attack_start=first_attack_start,
            known_ips=known_ips,
        )
        selected_rows = select_scenario_edges(
            spec=spec,
            rows=candidate_rows,
            before_lookup=before_lookup,
            before_services=before_services,
            max_edges_per_graph=max_edges_per_graph,
            include_zero_byte_scans=include_zero_byte_scans,
            include_attacker=include_attacker,
        )
        maps.append(
            build_scenario_map_payload(
                spec=spec,
                candidate_rows=candidate_rows,
                selected_rows=selected_rows,
                before_lookup=before_lookup,
                before_services=before_services,
                generated_at=generated_at,
                active_model_type=active_model_type,
            )
        )
    return {
        "status": "ok",
        "generatedAt": generated_at,
        "firstAttackStart": first_attack_start,
        "activeModelType": active_model_type,
        "knownScenarioIpsCount": len(KNOWN_SCENARIO_ASSETS),
        "knownScenarioIps": known_ips,
        "attackerIp": ATTACKER_IP,
        "scenarioCommunicationMapsGenerated": len(maps),
        "maps": maps,
        "validation": "SCENARIO COMMUNICATION MAPS OK",
    }


def write_scenario_viz_graphs_to_neo4j(session, scenario_maps):
    create_visual_constraints(session)
    visual_graphs = []
    for item in scenario_maps.get("maps", []):
        graph_id = item["graphId"]
        reset_visual_graph(session, graph_id)
        create_visual_graph_metadata(
            session=session,
            graph_id=graph_id,
            title=item["title"],
            description=item["description"],
            generated_at=item["generatedAt"],
        )
        device_rows = []
        attacker_device_rows = []
        service_rows = []
        for node in item["nodes"]:
            properties = {key: value for key, value in node.items() if key not in {"id", "label", "description"}}
            row = base_viz_row(
                graph_id=graph_id,
                node_id=node["id"],
                label=node["label"],
                description=node["description"],
                generated_at=item["generatedAt"],
                properties=properties,
            )
            if node["nodeKind"] == "scenario_service":
                service_rows.append(row)
            elif node.get("isScenarioAttackerDevice"):
                attacker_device_rows.append(row)
            else:
                device_rows.append(row)
        rel_rows = [
            base_viz_rel(
                graph_id=graph_id,
                source=edge["source"],
                target=edge["target"],
                generated_at=item["generatedAt"],
                properties={key: value for key, value in edge.items() if key not in {"source", "target"}},
            )
            for edge in item["edges"]
        ]
        create_viz_nodes(session, "VizScenarioDevice", device_rows)
        create_viz_nodes(session, "VizScenarioAttackerDevice", attacker_device_rows)
        create_viz_nodes(session, "VizScenarioService", service_rows)
        if attacker_device_rows:
            session.run(
                """
                MATCH (n:VizScenarioAttackerDevice)
                WHERE n.graphId = $graphId
                SET n:VizScenarioDevice
                """,
                graphId=graph_id,
            ).consume()
        create_viz_relationships(session, "VIZ_SCENARIO_COMMUNICATES", rel_rows)
        graph = finalize_visual_graph(session, graph_id, item["query"])
        graph_properties = {
            "mode": item["mode"],
            "period": item["period"],
            "selector": item["selector"],
            "activeModelType": item["activeModelType"],
            "knownScenarioIpsCount": item["knownScenarioIpsCount"],
            "attackerIp": item["attackerIp"],
            "attackerIncluded": item["attackerIncluded"],
            "networksIncluded": item["networksIncluded"],
            "externalMassIpsExcluded": item["externalMassIpsExcluded"],
            "candidateEdges": item["candidateEdges"],
            "selectedEdges": item["selectedEdges"],
            "deviceCount": item["deviceCount"],
            "serviceCount": item["serviceCount"],
            "validation": item["validation"],
        }
        session.run(
            """
            MATCH (g:VizGraph {id: $graphId})
            SET g += $properties
            """,
            graphId=graph_id,
            properties=graph_properties,
        ).consume()
        graph.update(graph_properties)
        visual_graphs.append(graph)
    return visual_graphs


def validate_scenario_viz_graphs(session):
    known_ips = known_scenario_ips()
    found = run_query(
        session,
        """
        MATCH (d:Device)
        WHERE d.ip IN $knownIps
        RETURN count(DISTINCT d.ip) AS foundKnownScenarioIps
        """,
        {"knownIps": known_ips},
    )[0]
    outside = run_query(
        session,
        """
        MATCH (n:VizNode)
        WHERE n.graphId STARTS WITH 'viz_scenario_'
        RETURN
          count(n) AS totalNodes,
          sum(CASE WHEN n.ip IS NOT NULL AND NOT n.ip IN $knownIps THEN 1 ELSE 0 END) AS nodesOutsideAllowlist
        """,
        {"knownIps": known_ips},
    )[0]
    rels = run_query(
        session,
        """
        MATCH (a:VizNode)-[r:VIZ_SCENARIO_COMMUNICATES]->(b:VizNode)
        WHERE a.graphId STARTS WITH 'viz_scenario_'
        RETURN
          count(r) AS relationships,
          sum(CASE WHEN a:VizScenarioDevice OR a:VizScenarioAttackerDevice THEN 0 ELSE 1 END) AS invalidSources,
          sum(CASE WHEN b:VizScenarioService THEN 0 ELSE 1 END) AS invalidTargets
        """
    )[0]
    attackers = run_query(
        session,
        """
        MATCH (n:VizScenarioAttackerDevice)
        WHERE n.graphId STARTS WITH 'viz_scenario_'
        RETURN collect(DISTINCT n.graphId) AS graphIds, count(DISTINCT n.graphId) AS graphsWithAttacker
        """
    )[0]
    attacker_edges = run_query(
        session,
        """
        MATCH (a:VizScenarioAttackerDevice)-[r:VIZ_SCENARIO_COMMUNICATES]->(b:VizScenarioService)
        RETURN
          a.graphId AS graphId,
          a.displayLabel AS attacker,
          b.displayLabel AS service,
          b.network AS serviceNetwork,
          r.totalBytesHuman AS bytes,
          r.flows AS flows,
          r.phases AS phases,
          r.anomalyCount AS anomalies,
          r.maxAnomalyScore AS maxScore
        ORDER BY r.totalBytes DESC, r.flows DESC
        LIMIT 15
        """
    )
    return {
        "foundKnownScenarioIps": as_int(found.get("foundKnownScenarioIps")),
        "totalNodes": as_int(outside.get("totalNodes")),
        "nodesOutsideAllowlist": as_int(outside.get("nodesOutsideAllowlist")),
        "relationships": as_int(rels.get("relationships")),
        "invalidSources": as_int(rels.get("invalidSources")),
        "invalidTargets": as_int(rels.get("invalidTargets")),
        "attackerIncludedInScenarioMaps": as_int(attackers.get("graphsWithAttacker")) > 0,
        "attackerGraphIds": attackers.get("graphIds") or [],
        "attackerTopRelationships": attacker_edges,
        "scenarioMapsOnlyKnownScenarioIps": as_int(outside.get("nodesOutsideAllowlist")) == 0,
        "scenarioMapsNoMassExternalIps": as_int(outside.get("nodesOutsideAllowlist")) == 0,
        "scenarioMapsDeviceToServiceOnly": as_int(rels.get("invalidSources")) == 0 and as_int(rels.get("invalidTargets")) == 0,
    }


def export_scenario_communication_json(scenario_maps, neo4j_validation=None):
    output_files = {}
    for item in scenario_maps.get("maps", []):
        path = SCENARIO_MAP_FILES[item["graphId"]]
        write_json(path, item)
        output_files[item["graphId"]] = file_info(path)
    neo4j_validation = neo4j_validation or {}
    attacker_included = any(item.get("attackerIncluded") for item in scenario_maps.get("maps", []))
    networks = sorted({
        network
        for item in scenario_maps.get("maps", [])
        for network in item.get("networksIncluded", [])
        if network
    })
    summary = {
        "status": "ok",
        "generatedAt": scenario_maps.get("generatedAt"),
        "firstAttackStart": scenario_maps.get("firstAttackStart"),
        "activeModelType": scenario_maps.get("activeModelType"),
        "scenarioCommunicationMapsGenerated": scenario_maps.get("scenarioCommunicationMapsGenerated", 0),
        "knownScenarioIpsCount": scenario_maps.get("knownScenarioIpsCount", len(KNOWN_SCENARIO_ASSETS)),
        "knownScenarioIps": scenario_maps.get("knownScenarioIps", known_scenario_ips()),
        "attackerIp": ATTACKER_IP,
        "attackerIncludedInScenarioMaps": neo4j_validation.get("attackerIncludedInScenarioMaps", attacker_included),
        "attackerTopRelationships": neo4j_validation.get("attackerTopRelationships", []),
        "scenarioMapsOnlyKnownScenarioIps": neo4j_validation.get("scenarioMapsOnlyKnownScenarioIps", True),
        "scenarioMapsNoMassExternalIps": neo4j_validation.get("scenarioMapsNoMassExternalIps", True),
        "scenarioMapsDeviceToServiceOnly": neo4j_validation.get("scenarioMapsDeviceToServiceOnly", True),
        "networksIncluded": networks,
        "externalMassIpsExcluded": True,
        "mapNodeCounts": {
            item["graphId"]: item["nodeCount"]
            for item in scenario_maps.get("maps", [])
        },
        "mapRelationshipCounts": {
            item["graphId"]: item["relationshipCount"]
            for item in scenario_maps.get("maps", [])
        },
        "maps": [
            {
                "graphId": item["graphId"],
                "title": item["title"],
                "mode": item["mode"],
                "period": item["period"],
                "nodes": item["nodeCount"],
                "relationships": item["relationshipCount"],
                "candidateEdges": item["candidateEdges"],
                "selectedEdges": item["selectedEdges"],
                "deviceCount": item["deviceCount"],
                "serviceCount": item["serviceCount"],
                "attackerIncluded": item["attackerIncluded"],
                "networksIncluded": item["networksIncluded"],
                "query": item["query"],
                "json": str(SCENARIO_MAP_FILES[item["graphId"]]),
                "warning": item.get("warning", ""),
            }
            for item in scenario_maps.get("maps", [])
        ],
        "outputFiles": output_files,
        "neo4jValidation": neo4j_validation,
        "validation": scenario_maps.get("validation", "SCENARIO COMMUNICATION MAPS OK"),
    }
    write_json(SCENARIO_MAPS_SUMMARY_JSON, summary)
    summary["outputFiles"]["scenario_communication_maps_summary"] = file_info(SCENARIO_MAPS_SUMMARY_JSON)
    write_json(SCENARIO_MAPS_SUMMARY_JSON, summary)
    return summary


def create_visual_story_graphs(session, anomaly_rows, generated_at):
    create_visual_constraints(session)
    visual_graphs = [
        create_viz_attack_timeline(session, generated_at),
        create_viz_attacker_impact(session, anomaly_rows, generated_at),
        create_viz_critical_cases(session, anomaly_rows, generated_at),
        create_viz_dirb_pattern(session, anomaly_rows, generated_at),
        create_viz_enterprise_topology(session, generated_at),
        create_viz_zone_anomaly_flow(session, generated_at),
        create_viz_external_exposure_summary(session, generated_at),
        create_viz_scanned_ports_summary(session, generated_at),
    ]
    generated_count = sum(1 for graph in visual_graphs if graph.get("nodes", 0) > 0)
    if generated_count < 3:
        raise RuntimeError(f"Se generaron pocos grafos visuales: {generated_count}")
    return {
        "visualGraphs": visual_graphs,
        "visualGraphsGenerated": generated_count,
        "visualGraphsValidation": VISUAL_GRAPHS_VALIDATION,
    }


def create_anomaly_case_constraint(session):
    session.run(
        """
        CREATE CONSTRAINT anomalycase_id IF NOT EXISTS
        FOR (c:AnomalyCase)
        REQUIRE c.id IS UNIQUE
        """
    ).consume()


def write_anomaly_cases_to_neo4j(session, cases):
    rows = [
        {
            "caseId": case["caseId"],
            "title": case["title"],
            "severity": case["severity"],
            "srcIp": case["srcIp"],
            "serviceId": case["serviceId"],
            "windowId": case["windowId"],
            "phase": case["phase"],
            "label": case["label"],
            "anomalyScore": case["anomalyScore"],
            "explanation": case["explanation"],
            "modelType": case.get("modelType", case.get("modelVersion", MODEL_VERSION)),
            "modelVersion": case["modelVersion"],
            "generatedAt": case["generatedAt"],
        }
        for case in cases
    ]

    node_query = """
    UNWIND $rows AS row
    MERGE (c:AnomalyCase {id: row.caseId})
    ON CREATE SET c.createdAt = row.generatedAt
    SET
      c.title = row.title,
      c.severity = row.severity,
      c.updatedAt = row.generatedAt,
      c.srcIp = row.srcIp,
      c.serviceId = row.serviceId,
      c.windowId = row.windowId,
      c.phase = row.phase,
      c.label = row.label,
      c.anomalyScore = row.anomalyScore,
      c.explanation = row.explanation,
      c.modelType = row.modelType,
      c.modelVersion = row.modelVersion
    WITH c, row
    MATCH (d:Device {ip: row.srcIp})
    MATCH (s:Service {id: row.serviceId})
    MATCH (w:TimeWindow {windowId: row.windowId})
    MERGE (c)-[:INVOLVES_DEVICE]->(d)
    MERGE (c)-[:INVOLVES_SERVICE]->(s)
    MERGE (c)-[:OCCURS_IN_WINDOW]->(w)
    RETURN count(DISTINCT c) AS casesLinked
    """
    phase_query = """
    UNWIND $rows AS row
    MATCH (c:AnomalyCase {id: row.caseId})
    MATCH (p:AttackPhase {name: row.phase})
    MERGE (c)-[:HAS_PHASE]->(p)
    RETURN count(DISTINCT c) AS casesWithPhase
    """
    count_query = """
    MATCH (c:AnomalyCase)
    RETURN count(c) AS cases, count(DISTINCT c.id) AS distinctCases
    """

    create_anomaly_case_constraint(session)
    linked = session.run(node_query, rows=rows).single()
    phase_linked = session.run(phase_query, rows=rows).single()
    counts = session.run(count_query).single()
    linked_data = linked.data() if linked else {}
    phase_data = phase_linked.data() if phase_linked else {}
    count_data = counts.data() if counts else {}

    if as_int(count_data.get("cases")) != as_int(count_data.get("distinctCases")):
        raise RuntimeError(
            "AnomalyCase contiene duplicados: "
            f"cases={count_data.get('cases')}, distinctCases={count_data.get('distinctCases')}"
        )

    return {
        "enabled": True,
        "requestedCases": len(rows),
        "casesLinked": as_int(linked_data.get("casesLinked")),
        "casesWithPhase": as_int(phase_data.get("casesWithPhase")),
        "totalCases": as_int(count_data.get("cases")),
        "distinctCases": as_int(count_data.get("distinctCases")),
        "idempotent": True,
    }


def export_graph_views(
    top_n,
    suspicious_ip_limit,
    affected_services_limit,
    write_neo4j_cases,
    write_visual_graphs=True,
    include_internal_communication_maps=True,
    internal_map_max_edges=80,
    internal_map_top_services_per_device=8,
    internal_map_min_total_bytes=1,
    internal_map_include_attacker_edges_always=True,
    include_scenario_communication_maps=True,
    scenario_map_max_edges=100,
    scenario_map_include_zero_byte_scans=True,
    scenario_map_include_attacker=True,
):
    start = time.time()
    generated_at = datetime.now(timezone.utc).isoformat()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    driver = GraphDatabase.driver(
        NEO4J_URI,
        auth=neo4j_auth(),
    )

    try:
        driver.verify_connectivity()
        with driver.session(database="neo4j") as session:
            global_summary = get_global_summary(session)
            anomaly_rows = get_anomaly_rows(session)

            topology = build_topology_overview(session, global_summary)
            top_subgraphs = build_top_anomaly_subgraphs(anomaly_rows, top_n)
            attack_sequence = build_attack_sequence(anomaly_rows)
            suspicious_profiles = build_suspicious_ip_profiles(anomaly_rows, suspicious_ip_limit)
            affected_services = build_affected_services(anomaly_rows, affected_services_limit)
            anomaly_cases = build_anomaly_cases(anomaly_rows[:top_n], generated_at)

            neo4j_cases = {"enabled": False, "reason": "write_neo4j_cases desactivado"}
            if write_neo4j_cases:
                neo4j_cases = write_anomaly_cases_to_neo4j(session, anomaly_cases["items"])

            visual_graphs_result = {
                "visualGraphs": [],
                "visualGraphsGenerated": 0,
                "visualGraphsValidation": "VISUAL GRAPHS SKIPPED",
            }
            if write_visual_graphs:
                visual_graphs_result = create_visual_story_graphs(
                    session=session,
                    anomaly_rows=anomaly_rows,
                    generated_at=generated_at,
                )

            internal_maps_summary = {
                "status": "skipped",
                "internalCommunicationMapsGenerated": 0,
                "validation": "INTERNAL COMMUNICATION MAPS SKIPPED",
            }
            if include_internal_communication_maps:
                internal_maps = collect_internal_communication_maps(
                    session=session,
                    generated_at=generated_at,
                    active_model_type=global_summary.get("activeModelType", MODEL_VERSION),
                    max_edges_per_graph=internal_map_max_edges,
                    top_services_per_device=internal_map_top_services_per_device,
                    min_total_bytes=internal_map_min_total_bytes,
                    include_attacker_edges_always=internal_map_include_attacker_edges_always,
                )
                internal_visual_graphs = []
                neo4j_validation = {}
                if write_visual_graphs:
                    internal_visual_graphs = write_internal_viz_graphs_to_neo4j(session, internal_maps)
                    neo4j_validation = validate_internal_viz_graphs(session)
                    visual_graphs_result["visualGraphs"].extend(internal_visual_graphs)
                    visual_graphs_result["visualGraphsGenerated"] = sum(
                        1 for graph in visual_graphs_result["visualGraphs"]
                        if as_int(graph.get("nodes")) > 0
                    )
                    visual_graphs_result["visualGraphsValidation"] = VISUAL_GRAPHS_VALIDATION
                internal_maps_summary = export_internal_communication_json(
                    internal_maps=internal_maps,
                    neo4j_validation=neo4j_validation,
                )

            scenario_maps_summary = {
                "status": "skipped",
                "scenarioCommunicationMapsGenerated": 0,
                "validation": "SCENARIO COMMUNICATION MAPS SKIPPED",
            }
            if include_scenario_communication_maps:
                scenario_maps = collect_scenario_communication_maps(
                    session=session,
                    generated_at=generated_at,
                    active_model_type=global_summary.get("activeModelType", MODEL_VERSION),
                    max_edges_per_graph=scenario_map_max_edges,
                    include_zero_byte_scans=scenario_map_include_zero_byte_scans,
                    include_attacker=scenario_map_include_attacker,
                )
                scenario_visual_graphs = []
                scenario_validation = {}
                if write_visual_graphs:
                    scenario_visual_graphs = write_scenario_viz_graphs_to_neo4j(session, scenario_maps)
                    scenario_validation = validate_scenario_viz_graphs(session)
                    visual_graphs_result["visualGraphs"].extend(scenario_visual_graphs)
                    visual_graphs_result["visualGraphsGenerated"] = sum(
                        1 for graph in visual_graphs_result["visualGraphs"]
                        if as_int(graph.get("nodes")) > 0
                    )
                    visual_graphs_result["visualGraphsValidation"] = VISUAL_GRAPHS_VALIDATION
                scenario_maps_summary = export_scenario_communication_json(
                    scenario_maps=scenario_maps,
                    neo4j_validation=scenario_validation,
                )
    finally:
        driver.close()

    demo_queries = build_demo_queries()
    visual_queries = build_visual_queries()

    write_json(TOPOLOGY_JSON, topology)
    write_json(TOP_SUBGRAPHS_JSON, top_subgraphs)
    write_json(ATTACK_SEQUENCE_JSON, attack_sequence)
    write_json(SUSPICIOUS_IPS_JSON, suspicious_profiles)
    write_json(AFFECTED_SERVICES_JSON, affected_services)
    write_json(ANOMALY_CASES_JSON, anomaly_cases)
    write_text(DEMO_QUERIES_CYPHER, demo_queries)
    write_text(VISUAL_QUERIES_CYPHER, visual_queries)

    output_files = {
        "topology_overview": file_info(TOPOLOGY_JSON),
        "top_anomaly_subgraphs": file_info(TOP_SUBGRAPHS_JSON),
        "attack_sequence": file_info(ATTACK_SEQUENCE_JSON),
        "suspicious_ip_profiles": file_info(SUSPICIOUS_IPS_JSON),
        "affected_services": file_info(AFFECTED_SERVICES_JSON),
        "anomaly_cases": file_info(ANOMALY_CASES_JSON),
        "neo4j_demo_queries": file_info(DEMO_QUERIES_CYPHER),
        "neo4j_visual_queries": file_info(VISUAL_QUERIES_CYPHER),
        "internal_communication_maps_summary": file_info(INTERNAL_MAPS_SUMMARY_JSON),
        "scenario_communication_maps_summary": file_info(SCENARIO_MAPS_SUMMARY_JSON),
        "graph_views_summary": {
            "path": str(SUMMARY_JSON),
            "exists": False,
            "size_bytes": 0,
        },
    }
    for graph_id, path in INTERNAL_MAP_FILES.items():
        output_files[graph_id] = file_info(path)
    for graph_id, path in SCENARIO_MAP_FILES.items():
        output_files[graph_id] = file_info(path)

    for name, info in output_files.items():
        if name == "graph_views_summary":
            continue
        if not include_internal_communication_maps and (name.startswith("viz_internal_") or name == "internal_communication_maps_summary"):
            continue
        if not include_scenario_communication_maps and (name.startswith("viz_scenario_") or name == "scenario_communication_maps_summary"):
            continue
        if not info["exists"] or info["size_bytes"] <= 0:
            raise RuntimeError(f"Artefacto de vistas graficas invalido: {name}")

    elapsed = round(time.time() - start, 2)
    summary = {
        "status": "ok",
        "message": "Workflow 08 completado correctamente. Vistas graficas de anomalias generadas.",
        "generatedAt": generated_at,
        "elapsedSeconds": elapsed,
        "outputDir": str(OUTPUT_DIR),
        **global_summary,
        "topAnomalySubgraphs": top_subgraphs["count"],
        "attackSequenceItems": attack_sequence["count"],
        "suspiciousIpProfiles": suspicious_profiles["count"],
        "affectedServices": affected_services["count"],
        "anomalyCases": anomaly_cases["count"],
        "neo4jCases": neo4j_cases,
        "visualGraphs": visual_graphs_result["visualGraphs"],
        "visualGraphsGenerated": visual_graphs_result["visualGraphsGenerated"],
        "visualGraphsValidation": visual_graphs_result["visualGraphsValidation"],
        "visualQueriesCypher": str(VISUAL_QUERIES_CYPHER),
        "internalCommunicationMapsGenerated": internal_maps_summary.get("internalCommunicationMapsGenerated", 0),
        "internalCommunicationMapsSummary": str(INTERNAL_MAPS_SUMMARY_JSON),
        "internalCommunicationMaps": internal_maps_summary.get("maps", []),
        "internalEmployeeDeviceCount": internal_maps_summary.get("internalEmployeeDeviceCount", 0),
        "internalAttackerDeviceCount": internal_maps_summary.get("internalAttackerDeviceCount", 0),
        "noExternalDevicesInInternalMaps": internal_maps_summary.get("noExternalDevicesInInternalMaps", True),
        "noExternalServicesInInternalMaps": internal_maps_summary.get("noExternalServicesInInternalMaps", True),
        "onlyDeviceToServiceRelationships": internal_maps_summary.get("onlyDeviceToServiceRelationships", True),
        "scenarioCommunicationMapsGenerated": scenario_maps_summary.get("scenarioCommunicationMapsGenerated", 0),
        "scenarioCommunicationMapsSummary": str(SCENARIO_MAPS_SUMMARY_JSON),
        "scenarioCommunicationMaps": scenario_maps_summary.get("maps", []),
        "knownScenarioIpsCount": scenario_maps_summary.get("knownScenarioIpsCount", len(KNOWN_SCENARIO_ASSETS)),
        "attackerIp": scenario_maps_summary.get("attackerIp", ATTACKER_IP),
        "attackerIncludedInScenarioMaps": scenario_maps_summary.get("attackerIncludedInScenarioMaps", False),
        "scenarioMapsOnlyKnownScenarioIps": scenario_maps_summary.get("scenarioMapsOnlyKnownScenarioIps", True),
        "scenarioMapsNoMassExternalIps": scenario_maps_summary.get("scenarioMapsNoMassExternalIps", True),
        "scenarioMapsDeviceToServiceOnly": scenario_maps_summary.get("scenarioMapsDeviceToServiceOnly", True),
        "scenarioAttackerTopRelationships": scenario_maps_summary.get("attackerTopRelationships", []),
        "outputFiles": output_files,
        "validation": VALIDATION,
    }

    write_json(SUMMARY_JSON, summary)
    summary["outputFiles"]["graph_views_summary"] = file_info(SUMMARY_JSON)
    write_json(SUMMARY_JSON, summary)

    return summary


def parse_args():
    parser = ArgumentParser(description="Exporta vistas graficas de anomalias GNN desde Neo4j.")
    parser.add_argument("--top-n", type=int, default=50)
    parser.add_argument("--suspicious-ip-limit", type=int, default=20)
    parser.add_argument("--affected-services-limit", type=int, default=20)
    parser.add_argument("--write-neo4j-cases", action="store_true")
    parser.add_argument("--write-visual-graphs", dest="write_visual_graphs", action="store_true", default=True)
    parser.add_argument("--skip-visual-graphs", dest="write_visual_graphs", action="store_false")
    parser.add_argument("--include-internal-communication-maps", dest="include_internal_communication_maps", action="store_true", default=True)
    parser.add_argument("--skip-internal-communication-maps", dest="include_internal_communication_maps", action="store_false")
    parser.add_argument("--internal-map-max-edges", type=int, default=80)
    parser.add_argument("--internal-map-top-services-per-device", type=int, default=8)
    parser.add_argument("--internal-map-min-total-bytes", type=int, default=1)
    parser.add_argument("--skip-internal-map-attacker-edges-always", dest="internal_map_include_attacker_edges_always", action="store_false", default=True)
    parser.add_argument("--include-scenario-communication-maps", dest="include_scenario_communication_maps", action="store_true", default=True)
    parser.add_argument("--skip-scenario-communication-maps", dest="include_scenario_communication_maps", action="store_false")
    parser.add_argument("--scenario-map-max-edges", type=int, default=100)
    parser.add_argument("--scenario-map-include-zero-byte-scans", dest="scenario_map_include_zero_byte_scans", action="store_true", default=True)
    parser.add_argument("--skip-scenario-map-zero-byte-scans", dest="scenario_map_include_zero_byte_scans", action="store_false")
    parser.add_argument("--scenario-map-include-attacker", dest="scenario_map_include_attacker", action="store_true", default=True)
    parser.add_argument("--skip-scenario-map-attacker", dest="scenario_map_include_attacker", action="store_false")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.top_n <= 0:
        raise RuntimeError("--top-n debe ser > 0")
    if args.suspicious_ip_limit <= 0:
        raise RuntimeError("--suspicious-ip-limit debe ser > 0")
    if args.affected_services_limit <= 0:
        raise RuntimeError("--affected-services-limit debe ser > 0")
    if args.internal_map_max_edges <= 0:
        raise RuntimeError("--internal-map-max-edges debe ser > 0")
    if args.internal_map_top_services_per_device <= 0:
        raise RuntimeError("--internal-map-top-services-per-device debe ser > 0")
    if args.scenario_map_max_edges <= 0:
        raise RuntimeError("--scenario-map-max-edges debe ser > 0")

    summary = export_graph_views(
        top_n=args.top_n,
        suspicious_ip_limit=args.suspicious_ip_limit,
        affected_services_limit=args.affected_services_limit,
        write_neo4j_cases=args.write_neo4j_cases,
        write_visual_graphs=args.write_visual_graphs,
        include_internal_communication_maps=args.include_internal_communication_maps,
        internal_map_max_edges=args.internal_map_max_edges,
        internal_map_top_services_per_device=args.internal_map_top_services_per_device,
        internal_map_min_total_bytes=args.internal_map_min_total_bytes,
        internal_map_include_attacker_edges_always=args.internal_map_include_attacker_edges_always,
        include_scenario_communication_maps=args.include_scenario_communication_maps,
        scenario_map_max_edges=args.scenario_map_max_edges,
        scenario_map_include_zero_byte_scans=args.scenario_map_include_zero_byte_scans,
        scenario_map_include_attacker=args.scenario_map_include_attacker,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
