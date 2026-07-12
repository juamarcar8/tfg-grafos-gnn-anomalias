from __future__ import annotations

import argparse
import json
import math
import os
import shutil
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any

from neo4j import GraphDatabase
from neo4j.graph import Node as Neo4jNode
from neo4j.graph import Path as Neo4jPath
from neo4j.graph import Relationship as Neo4jRelationship


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT_DIR = ROOT / "data" / "reports" / "neo4j_nvl" / "graphs"

ZONE_COORDS = {
    "fox_zone_internet": {"x": 80, "y": 380},
    "fox_zone_dmz": {"x": 960, "y": 610},
    "fox_zone_intranet": {"x": 960, "y": 170},
    "fox_zone_frontier": {"x": 520, "y": 380},
    "fox_zone_other": {"x": 520, "y": 760},
}

ZONE_NAMES = {
    "fox_zone_internet": "INTERNET EXTERNO",
    "fox_zone_dmz": "DMZ",
    "fox_zone_intranet": "INTRANET",
}

NODE_COLORS = {
    "TopoZone": "#2563eb",
    "TopoAsset": "#16a34a",
    "TopoEndpoint": "#94a3b8",
    "firewall": "#f97316",
    "vpn": "#8b5cf6",
    "web": "#22c55e",
    "dns": "#eab308",
    "mail": "#38bdf8",
    "storage": "#14b8a6",
    "file_server": "#14b8a6",
    "intranet_server": "#0ea5e9",
    "external_endpoint": "#64748b",
}

REL_COLORS = {
    "CONNECTED_TO": "#f97316",
    "CONTAINS": "#94a3b8",
    "CONTAINS_ENDPOINT": "#cbd5e1",
    "COMMUNICATES_WITH": "#64748b",
}


@dataclass
class NvlGraph:
    title: str
    description: str
    nodes: dict[str, dict[str, Any]]
    relationships: dict[str, dict[str, Any]]
    tables: dict[str, Any]

    def to_json(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "description": self.description,
            "nodes": list(self.nodes.values()),
            "relationships": list(self.relationships.values()),
            "tables": self.tables,
        }


def sanitize(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): sanitize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    if hasattr(value, "iso_format"):
        try:
            return value.iso_format()
        except Exception:
            return str(value)
    return value


def connect():
    uri = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is required; no password is hardcoded by this script.")
    return GraphDatabase.driver(uri, auth=(user, password))


def run(session, query: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    return [dict(record) for record in session.run(query, params or {})]


def node_id(node: Neo4jNode | dict[str, Any], labels: list[str] | None = None) -> str:
    props = dict(node)
    labels = labels or list(getattr(node, "labels", []))
    if "TopoZone" in labels:
        return str(props.get("topoId") or props.get("name") or getattr(node, "element_id", "zone"))
    if "TopoAsset" in labels:
        return str(props.get("assetId") or props.get("ip") or props.get("name") or getattr(node, "element_id", "asset"))
    if "TopoEndpoint" in labels:
        endpoint = props.get("endpointId") or props.get("ip") or props.get("name") or getattr(node, "element_id", "endpoint")
        return f"endpoint:{endpoint}"
    if props.get("ip"):
        return f"endpoint:{props['ip']}"
    return str(props.get("id") or getattr(node, "element_id", "node"))


def zone_for_ip(ip: str) -> str:
    if ip.startswith("10.35."):
        return "fox_zone_intranet"
    if ip.startswith("172.17."):
        return "fox_zone_dmz"
    if ip.startswith("192.168."):
        return "fox_zone_internet"
    return "unknown"


def bytes_human(value: float | int | None) -> str:
    n = float(value or 0)
    units = ["B", "KB", "MB", "GB", "TB"]
    i = 0
    while abs(n) >= 1024 and i < len(units) - 1:
        n /= 1024.0
        i += 1
    if i == 0:
        return f"{int(n)} {units[i]}"
    return f"{n:.2f} {units[i]}"


def port_summary(ports: list[dict[str, Any]]) -> str:
    clean = sorted(ports or [], key=lambda p: float(p.get("bytes") or 0), reverse=True)
    labels = [str(p.get("port") or "n/d") for p in clean[:3]]
    if len(clean) > 3:
        labels.append(f"+{len(clean) - 3}")
    return ", ".join(labels) if labels else "sin puertos"


def clean_port_label(port: Any) -> str:
    label = str(port or "n/d").strip()
    if "/" in label:
        return label.split("/", 1)[0]
    return label


def short_bytes_human(value: float | int | None) -> str:
    human = bytes_human(value)
    parts = human.split(" ", 1)
    if len(parts) != 2 or parts[1] == "B":
        return human
    try:
        return f"{float(parts[0]):.1f} {parts[1]}"
    except ValueError:
        return human


def short_port_summary(ports: list[dict[str, Any]]) -> str:
    clean = sorted(ports or [], key=lambda p: float(p.get("bytes") or 0), reverse=True)
    labels = [clean_port_label(p.get("port")) for p in clean[:2]]
    if len(clean) > 2:
        labels.append(f"+{len(clean) - 2}")
    return ",".join(labels) if labels else "n/d"


def full_port_summary(ports: list[dict[str, Any]]) -> str:
    clean = sorted(ports or [], key=lambda p: float(p.get("bytes") or 0), reverse=True)
    labels = [str(p.get("port") or "n/d") for p in clean[:3]]
    if len(clean) > 3:
        return f"{', '.join(labels)} (+{len(clean) - 3})"
    return ", ".join(labels) if labels else "sin puertos"


def zone_display(zone_id: str | None) -> str:
    if zone_id == "fox_zone_intranet":
        return "INTRANET"
    if zone_id == "fox_zone_dmz":
        return "DMZ"
    if zone_id == "fox_zone_internet":
        return "INTERNET EXTERNO"
    if zone_id == "fox_zone_frontier":
        return "FRONTERA"
    return "OTROS"


def classify_ip_context(ip: str, known_asset: dict[str, Any] | None = None, zone_id: str | None = None) -> dict[str, Any]:
    if known_asset:
        known_name = known_asset.get("name") or known_asset.get("display") or known_asset.get("caption") or known_asset.get("assetId") or ""
        return {
            "ipType": "activo conocido",
            "knownName": known_name,
            "zone": zone_display(zone_id or known_asset.get("zone") or zone_for_ip(ip)),
            "isKnownAsset": True,
        }
    inferred_zone = zone_for_ip(ip)
    if inferred_zone == "fox_zone_intranet":
        return {"ipType": "endpoint interno observado", "knownName": "", "zone": "INTRANET", "isKnownAsset": False}
    if inferred_zone == "fox_zone_dmz":
        return {"ipType": "endpoint DMZ observado", "knownName": "", "zone": "DMZ", "isKnownAsset": False}
    if inferred_zone == "fox_zone_internet":
        return {"ipType": "endpoint externo observado", "knownName": "", "zone": "INTERNET EXTERNO", "isKnownAsset": False}
    return {"ipType": "desconocido/otro", "knownName": "", "zone": "OTROS", "isKnownAsset": False}


def node_color(labels: list[str], props: dict[str, Any]) -> str:
    kind = str(props.get("type") or props.get("nodeKind") or "").lower()
    for key, color in NODE_COLORS.items():
        if key.lower() in kind:
            return color
    if "TopoZone" in labels:
        return NODE_COLORS["TopoZone"]
    if "TopoAsset" in labels:
        return NODE_COLORS["TopoAsset"]
    if "TopoEndpoint" in labels:
        return NODE_COLORS["TopoEndpoint"]
    return "#93c5fd"


def short_asset_caption(props: dict[str, Any]) -> str:
    kind = str(props.get("type") or "").lower()
    display = str(props.get("display") or props.get("name") or props.get("caption") or props.get("ip") or "Activo")
    mapping = [
        ("vpn", "VPN"),
        ("web", "Web"),
        ("mail", "Mail"),
        ("dns", "DNS"),
        ("firewall", "Firewall"),
        ("storage", "Cloud"),
        ("file", "File share"),
        ("intranet", "Intranet"),
    ]
    for key, label in mapping:
        if key in kind or key in display.lower():
            return label
    return display.split("|")[0].strip()[:22]


def node_type(labels: list[str], props: dict[str, Any]) -> str:
    if "TopoZone" in labels:
        return "TopoZone"
    if "TopoAsset" in labels:
        return "TopoAsset"
    if "TopoEndpoint" in labels:
        return "TopoEndpoint"
    return str(props.get("type") or "Node")


def caption_for_node(labels: list[str], props: dict[str, Any]) -> str:
    if "TopoZone" in labels:
        return str(props.get("display") or props.get("caption") or props.get("name") or "Zona").split("|")[0].strip()
    if "TopoAsset" in labels:
        return short_asset_caption(props)
    if "TopoEndpoint" in labels:
        return str(props.get("caption") or props.get("display") or props.get("ip") or props.get("name") or "Endpoint").split("|")[0].strip()
    return str(props.get("caption") or props.get("display") or props.get("name") or props.get("ip") or "nodo")


def base_nvl_node(node: Neo4jNode, zone_membership: dict[str, str], order: int = 0) -> dict[str, Any]:
    labels = list(node.labels)
    props = sanitize(dict(node))
    nid = node_id(node, labels)
    ntype = node_type(labels, props)
    zone_id = props.get("topoId") if ntype == "TopoZone" else zone_membership.get(nid) or zone_for_ip(str(props.get("ip") or ""))
    coords = coordinates_for_node(ntype, props, zone_id, order)
    if ntype == "TopoZone":
        size = 118
    elif "firewall" in str(props.get("type") or "").lower():
        size = 70
    elif ntype == "TopoAsset":
        size = 62
    else:
        size = 34
    props.setdefault("shortCaption", caption_for_node(labels, props))
    props.setdefault("zone", zone_id)
    return {
        "id": nid,
        "caption": caption_for_node(labels, props),
        "label": caption_for_node(labels, props),
        "type": ntype,
        "group": zone_id,
        "x": coords["x"],
        "y": coords["y"],
        "fixed": True,
        "pinned": True,
        "color": node_color(labels, props),
        "size": size,
        "properties": props,
    }


def coordinates_for_node(ntype: str, props: dict[str, Any], zone_id: str, order: int = 0) -> dict[str, float]:
    if ntype == "TopoZone":
        return ZONE_COORDS.get(str(props.get("topoId")), {"x": 300, "y": 220})

    kind = str(props.get("type") or "").lower()
    if "firewall" in kind:
        if zone_id == "fox_zone_intranet":
            return {"x": 560, "y": 210}
        if zone_id == "fox_zone_dmz":
            return {"x": 560, "y": 550}
        return {"x": 350, "y": 380}

    if zone_id == "fox_zone_intranet":
        return {"x": 1150 + (order % 3) * 170, "y": 75 + (order // 3) * 105}
    if zone_id == "fox_zone_dmz":
        return {"x": 1150 + (order % 3) * 170, "y": 510 + (order // 3) * 105}
    if zone_id == "fox_zone_internet":
        return {"x": -270 + (order % 3) * 150, "y": 230 + (order // 3) * 105}
    return {"x": 320 + (order % 5) * 130, "y": 760 + (order // 5) * 80}


def synthetic_endpoint(ip: str, order: int, preferred_zone: str | None = None) -> dict[str, Any]:
    zone_id = preferred_zone or zone_for_ip(ip)
    if zone_id == "fox_zone_intranet":
        x, y = 720, 45 + order * 52
    elif zone_id == "fox_zone_dmz":
        x, y = 720, 500 + order * 52
    elif zone_id == "fox_zone_internet":
        x, y = -470, 110 + order * 52
    else:
        x, y = -470, 710 + order * 48
    return {
        "id": f"endpoint:{ip}",
        "caption": ip,
        "label": ip,
        "type": "TopoEndpoint",
        "group": zone_id,
        "x": x,
        "y": y,
        "fixed": True,
        "pinned": True,
        "color": NODE_COLORS["external_endpoint"],
        "size": 38,
        "properties": {"ip": ip, "zone": zone_id, "source": "technical_graph_aggregate"},
    }


def is_boundary_kind(kind: str, view_zone: str | None) -> bool:
    kind_l = kind.lower()
    if "firewall" in kind_l:
        return True
    if view_zone == "fox_zone_intranet" and "vpn" in kind_l:
        return True
    return False


def communication_endpoint_coords(zone_id: str, order: int, view_zone: str | None, kind: str = "") -> dict[str, float]:
    if view_zone is not None and is_boundary_kind(kind, view_zone):
        return {"x": 0, "y": 300 + order * 112}
    if view_zone is None:
        layouts = {
            "fox_zone_internet": {"x": -620, "y": 120, "step": 96, "cols": 2, "col_gap": 170},
            "unknown": {"x": -620, "y": 690, "step": 92, "cols": 2, "col_gap": 170},
            "fox_zone_intranet": {"x": 290, "y": 70, "step": 96, "cols": 2, "col_gap": 170},
            "fox_zone_dmz": {"x": 290, "y": 520, "step": 96, "cols": 2, "col_gap": 170},
        }
    else:
        layouts = {
            "fox_zone_internet": {"x": 300, "y": 80, "step": 108, "cols": 2, "col_gap": 175},
            "fox_zone_intranet": {"x": 300, "y": 260, "step": 108, "cols": 2, "col_gap": 175},
            "fox_zone_dmz": {"x": 300, "y": 440, "step": 108, "cols": 2, "col_gap": 175},
            "unknown": {"x": 300, "y": 650, "step": 108, "cols": 2, "col_gap": 175},
        }
    layout = layouts.get(zone_id, layouts["unknown"])
    col = order % layout["cols"]
    row = order // layout["cols"]
    return {"x": layout["x"] + col * layout["col_gap"], "y": layout["y"] + row * layout["step"]}


def communication_asset_coords(zone_id: str, order: int, view_zone: str | None, kind: str = "") -> dict[str, float]:
    if is_boundary_kind(kind, view_zone):
        if view_zone is None:
            return {"x": 620, "y": 345 + min(order, 2) * 110}
        return {"x": 0, "y": 120 + order * 170}
    if view_zone is None:
        layouts = {
            "fox_zone_intranet": {"x": 1040, "y": 75, "step": 112, "cols": 2, "col_gap": 190},
            "fox_zone_dmz": {"x": 1040, "y": 520, "step": 112, "cols": 2, "col_gap": 190},
            "fox_zone_internet": {"x": -130, "y": 260, "step": 106, "cols": 2, "col_gap": 165},
            "unknown": {"x": 640, "y": 730, "step": 106, "cols": 2, "col_gap": 180},
        }
    else:
        layouts = {
            "fox_zone_intranet": {"x": 800, "y": 110, "step": 112, "cols": 2, "col_gap": 185},
            "fox_zone_dmz": {"x": 800, "y": 110, "step": 112, "cols": 2, "col_gap": 185},
            "fox_zone_internet": {"x": 800, "y": 110, "step": 112, "cols": 2, "col_gap": 185},
            "unknown": {"x": 800, "y": 560, "step": 112, "cols": 2, "col_gap": 185},
        }
    layout = layouts.get(zone_id, layouts["unknown"])
    col = order % layout["cols"]
    row = order // layout["cols"]
    return {"x": layout["x"] + col * layout["col_gap"], "y": layout["y"] + row * layout["step"]}


def communication_endpoint_node(ip: str, order: int, preferred_zone: str | None, view_zone: str | None, known_asset: dict[str, Any] | None = None) -> dict[str, Any]:
    zone_id = preferred_zone or zone_for_ip(ip)
    kind = ""
    if known_asset:
        kind = f"{known_asset.get('type') or ''} {known_asset.get('name') or ''} {known_asset.get('display') or ''}"
    coords = communication_endpoint_coords(zone_id, order, view_zone, kind)
    context = classify_ip_context(ip, known_asset, zone_id)
    props = {
        "ip": ip,
        "zone": context["zone"],
        "ipType": context["ipType"],
        "knownName": context["knownName"],
        "isKnownAsset": context["isKnownAsset"],
        "source": "technical_graph_aggregate",
    }
    return {
        "id": f"endpoint:{ip}",
        "caption": ip,
        "label": ip,
        "type": "TopoEndpoint",
        "group": zone_id,
        "x": coords["x"],
        "y": coords["y"],
        "fixed": True,
        "pinned": True,
        "color": NODE_COLORS["external_endpoint"],
        "size": 36,
        "properties": props,
    }


def relationship_id(rel: Neo4jRelationship, prefix: str = "rel") -> str:
    return str(getattr(rel, "element_id", None) or f"{prefix}:{id(rel)}")


def base_nvl_relationship(rel: Neo4jRelationship, from_id: str, to_id: str) -> dict[str, Any]:
    props = sanitize(dict(rel))
    rtype = rel.type
    caption = props.get("caption") or props.get("display") or ("" if rtype.startswith("CONTAINS") else rtype)
    if rtype == "CONNECTED_TO":
        caption = str(caption or "firewall")
    color = REL_COLORS.get(rtype, "#94a3b8")
    width = 2.2 if rtype == "CONNECTED_TO" else 0.8 if rtype.startswith("CONTAINS") else 1.5
    return {
        "id": relationship_id(rel),
        "from": from_id,
        "to": to_id,
        "caption": caption,
        "label": caption,
        "type": rtype,
        "color": color,
        "width": width,
        "properties": props,
    }


def communication_asset_node(asset: dict[str, Any], order: int, preferred_zone: str | None, view_zone: str | None) -> dict[str, Any]:
    asset_id = str(asset.get("assetId") or "")
    ip = str(asset.get("ip") or "")
    zone_id = preferred_zone or asset.get("zoneId") or zone_for_ip(ip)
    props = {
        "assetId": asset_id,
        "ip": ip,
        "name": asset.get("name") or asset.get("display") or asset.get("caption") or ip,
        "display": asset.get("display") or asset.get("name") or asset.get("caption") or ip,
        "caption": asset.get("caption") or asset.get("name") or asset.get("display") or ip,
        "type": asset.get("type"),
    }
    props.update(classify_ip_context(ip, asset, zone_id))
    coords = communication_asset_coords(
        zone_id,
        order,
        view_zone,
        f"{props.get('type') or ''} {props.get('name') or ''}",
    )
    return {
        "id": asset_id,
        "caption": short_asset_caption(props),
        "label": short_asset_caption(props),
        "type": "TopoAsset",
        "group": zone_id,
        "x": coords["x"],
        "y": coords["y"],
        "fixed": True,
        "pinned": True,
        "color": node_color(["TopoAsset"], props),
        "size": 60,
        "properties": sanitize(props),
    }


def collect_zone_membership(session) -> dict[str, str]:
    query = """
    MATCH (z:TopoZone)-[:CONTAINS]->(a:TopoAsset)
    RETURN z.topoId AS zoneId, a.assetId AS assetId, a.ip AS ip
    UNION
    MATCH (z:TopoZone)-[:CONTAINS_ENDPOINT]->(e:TopoEndpoint)
    RETURN z.topoId AS zoneId, coalesce(e.endpointId, e.ip, e.name) AS assetId, e.ip AS ip
    """
    out: dict[str, str] = {}
    for row in run(session, query):
        zone = row.get("zoneId")
        if row.get("assetId"):
            out[str(row["assetId"])] = zone
            out[f"endpoint:{row['assetId']}"] = zone
        if row.get("ip"):
            out[str(row["ip"])] = zone
            out[f"endpoint:{row['ip']}"] = zone
    return out


def collect_topo_assets_by_ip(session) -> dict[str, dict[str, Any]]:
    query = """
    MATCH (a:TopoAsset)
    OPTIONAL MATCH (z:TopoZone)-[:CONTAINS]->(a)
    RETURN a.ip AS ip,
      a.assetId AS assetId,
      a.name AS name,
      a.display AS display,
      a.caption AS caption,
      a.type AS type,
      z.topoId AS zoneId
    """
    assets: dict[str, dict[str, Any]] = {}
    for row in run(session, query):
        ip = row.get("ip")
        if not ip:
            continue
        assets[str(ip)] = sanitize(dict(row))
    return assets


def path_graph(session, query: str, title: str, description: str) -> NvlGraph:
    zone_membership = collect_zone_membership(session)
    graph = NvlGraph(title=title, description=description, nodes={}, relationships={}, tables={})
    order_by_zone: dict[str, int] = {}
    rows = run(session, query)
    for row in rows:
        path = row.get("p")
        if not isinstance(path, Neo4jPath):
            continue
        for node in path.nodes:
            labels = list(node.labels)
            props = dict(node)
            nid = node_id(node, labels)
            zone = props.get("topoId") if "TopoZone" in labels else zone_membership.get(nid) or zone_for_ip(str(props.get("ip") or ""))
            order = order_by_zone.get(zone, 0)
            if nid not in graph.nodes:
                graph.nodes[nid] = base_nvl_node(node, zone_membership, order)
                order_by_zone[zone] = order + 1
        for rel in path.relationships:
            from_id = node_id(rel.start_node)
            to_id = node_id(rel.end_node)
            rid = relationship_id(rel)
            if rid not in graph.relationships:
                graph.relationships[rid] = base_nvl_relationship(rel, from_id, to_id)
    return graph


def add_synthetic_zone_links(graph: NvlGraph) -> None:
    links = [
        ("fox_zone_internet", "fox_zone_dmz", "firewall"),
        ("fox_zone_internet", "fox_zone_intranet", "firewall"),
        ("fox_zone_dmz", "fox_zone_intranet", "frontera interna"),
    ]
    for source, target, caption in links:
        if source not in graph.nodes or target not in graph.nodes:
            continue
        rid = f"synthetic-zone-link:{source}->{target}"
        graph.relationships[rid] = {
            "id": rid,
            "from": source,
            "to": target,
            "caption": caption,
            "label": caption,
            "type": "CONNECTED_TO",
            "color": REL_COLORS["CONNECTED_TO"],
            "width": 2.6,
            "properties": {
                "source": "synthetic_json_only",
                "note": "Enlace visual de presentación; no se escribió en Neo4j.",
            },
        }


def zones_graph(session, title: str, description: str) -> NvlGraph:
    graph = NvlGraph(title=title, description=description, nodes={}, relationships={}, tables={})
    zone_membership = collect_zone_membership(session)
    rows = run(session, "MATCH (z:TopoZone) RETURN z ORDER BY z.order")
    for index, row in enumerate(rows):
        zone = row.get("z")
        if isinstance(zone, Neo4jNode):
            graph.nodes[node_id(zone)] = base_nvl_node(zone, zone_membership, index)
    add_synthetic_zone_links(graph)
    return graph


def communication_query(zone_id: str | None, max_communications: int) -> str:
    zone_filter = ""
    if zone_id:
        zone_filter = "MATCH (:TopoZone {topoId: $zoneId})-[:CONTAINS]->(dst)"
    else:
        zone_filter = ""
    return f"""
    MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
    WHERE coalesce(r.totalBytes, 0) > 0
    WITH
      src.ip AS srcIp,
      split(svc.id, ':')[0] AS dstIp,
      CASE
        WHEN size(split(svc.id, ':')) > 1 THEN split(svc.id, ':')[1]
        ELSE coalesce(toString(svc.port), 'n/d') + '/' + coalesce(svc.proto, 'n/d')
      END AS portProto,
      sum(toFloat(coalesce(r.totalBytes, 0))) AS portBytes,
      sum(toInteger(coalesce(r.flows, 0))) AS portFlows,
      count(DISTINCT r.windowId) AS activeWindows,
      sum(CASE WHEN coalesce(r.isAnomaly, false) THEN 1 ELSE 0 END) AS anomalyRelations,
      max(toFloat(coalesce(r.anomalyScore, 0))) AS maxScore
    MATCH (dst:TopoAsset {{ip: dstIp}})
    {zone_filter}
    WITH srcIp, dst,
      collect({{
        port: portProto,
        bytes: portBytes,
        flows: portFlows,
        windows: activeWindows,
        anomalyRelations: anomalyRelations,
        maxScore: maxScore
      }}) AS ports,
      sum(portBytes) AS totalBytes,
      sum(portFlows) AS totalFlows,
      sum(activeWindows) AS totalWindows,
      sum(anomalyRelations) AS totalAnomalyRelations,
      max(maxScore) AS totalMaxScore
    ORDER BY totalBytes DESC
    LIMIT $limit
    RETURN srcIp,
      dst.ip AS dstIp,
      dst.name AS dstName,
      dst.assetId AS dstAssetId,
      dst.type AS dstType,
      totalBytes,
      totalFlows,
      totalWindows,
      totalAnomalyRelations,
      totalMaxScore,
      ports
    """


def communications_graph(session, zone_id: str | None, title: str, description: str, max_communications: int) -> NvlGraph:
    graph = NvlGraph(title=title, description=description, nodes={}, relationships={}, tables={})
    zone_membership = collect_zone_membership(session)
    known_assets_by_ip = collect_topo_assets_by_ip(session)
    rows = run(session, communication_query(zone_id, max_communications), {"zoneId": zone_id, "limit": max_communications})
    endpoint_orders: dict[str, int] = {}
    asset_orders: dict[str, int] = {}
    for row in rows:
        src_ip = str(row["srcIp"])
        dst_asset_id = str(row["dstAssetId"])
        dst_zone = zone_membership.get(dst_asset_id) or zone_for_ip(str(row["dstIp"]))
        known_src_asset = known_assets_by_ip.get(src_ip)
        known_src_id = str((known_src_asset or {}).get("assetId") or "")
        src_zone = zone_membership.get(known_src_id) or zone_for_ip(src_ip)

        if known_src_asset and known_src_id:
            src_id = known_src_id
            if src_id not in graph.nodes:
                order = asset_orders.get(src_zone, 0)
                graph.nodes[src_id] = communication_asset_node(known_src_asset, order, src_zone, zone_id)
                asset_orders[src_zone] = order + 1
        else:
            src_id = f"endpoint:{src_ip}"
        if src_id not in graph.nodes:
            src_kind = ""
            if known_src_asset:
                src_kind = f"{known_src_asset.get('type') or ''} {known_src_asset.get('name') or ''} {known_src_asset.get('display') or ''}"
            order_key = f"{src_zone}:boundary" if zone_id is not None and is_boundary_kind(src_kind, zone_id) else src_zone
            order = endpoint_orders.get(order_key, 0)
            graph.nodes[src_id] = communication_endpoint_node(
                src_ip,
                order,
                src_zone,
                zone_id,
                known_src_asset,
            )
            endpoint_orders[order_key] = order + 1

        if dst_asset_id not in graph.nodes:
            order = asset_orders.get(dst_zone, 0)
            dst_asset = dict(known_assets_by_ip.get(str(row.get("dstIp") or "")) or {})
            dst_asset.update({
                "assetId": dst_asset_id,
                "ip": row.get("dstIp"),
                "name": row.get("dstName"),
                "caption": row.get("dstName") or row.get("dstIp"),
                "type": row.get("dstType"),
            })
            graph.nodes[dst_asset_id] = communication_asset_node(dst_asset, order, dst_zone, zone_id)
            asset_orders[dst_zone] = order + 1

        ports = sanitize(row.get("ports") or [])
        total_bytes = float(row.get("totalBytes") or 0)
        anomalies = int(row.get("totalAnomalyRelations") or 0)
        max_score = float(row.get("totalMaxScore") or 0)
        human = bytes_human(total_bytes)
        short_caption = f"{short_bytes_human(total_bytes)} | {short_port_summary(ports)}"
        full_caption = f"{human} | {full_port_summary(ports)}"
        width = max(1.2, min(5.0, 1.0 + math.log10(max(total_bytes, 1)) * 0.42))
        if max_score >= 5:
            color = "#dc2626"
            risk_level = "high"
        elif anomalies > 0:
            color = "#f97316"
            risk_level = "anomalous"
        else:
            color = "#64748b"
            risk_level = "normal"
        rid = f"comm:{src_ip}->{dst_asset_id}"
        graph.relationships[rid] = {
            "id": rid,
            "from": src_id,
            "to": dst_asset_id,
            "caption": "",
            "label": "",
            "shortCaption": short_caption,
            "type": "COMMUNICATES_WITH",
            "color": color,
            "width": width,
            "properties": {
                "shortCaption": short_caption,
                "fullCaption": full_caption,
                "bytesHuman": human,
                "totalBytes": total_bytes,
                "totalFlows": int(row.get("totalFlows") or 0),
                "activeWindows": int(row.get("totalWindows") or 0),
                "anomalyRelations": anomalies,
                "maxScore": max_score,
                "portSummary": full_port_summary(ports),
                "shortPortSummary": short_port_summary(ports),
                "topPorts": ports,
                "riskLevel": risk_level,
                "sourceIp": src_ip,
                "destinationIp": row.get("dstIp"),
                "destinationName": row.get("dstName"),
                "source": "Device-OBSERVED_IN_WINDOW-Service aggregate",
            },
        }

    graph.tables["communications"] = {
        "columns": ["srcIp", "dstIp", "dstName", "bytesHuman", "totalFlows", "totalWindows", "anomalyRelations", "maxScore", "ports"],
        "rows": [
            {
                "srcIp": row.get("srcIp"),
                "dstIp": row.get("dstIp"),
                "dstName": row.get("dstName"),
                "bytesHuman": bytes_human(row.get("totalBytes")),
                "totalFlows": row.get("totalFlows"),
                "totalWindows": row.get("totalWindows"),
                "anomalyRelations": row.get("totalAnomalyRelations"),
                "maxScore": row.get("totalMaxScore"),
                "ports": full_port_summary(row.get("ports") or []),
            }
            for row in rows
        ],
    }
    return graph


def table_graph(session, query: str, title: str, description: str, table_name: str) -> NvlGraph:
    rows = [sanitize(row) for row in run(session, query)]
    columns = list(rows[0].keys()) if rows else []
    return NvlGraph(
        title=title,
        description=description,
        nodes={},
        relationships={},
        tables={table_name: {"columns": columns, "rows": rows}},
    )


def write_graph(path: Path, graph: NvlGraph) -> dict[str, Any]:
    data = graph.to_json()
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return {
        "file": path.name,
        "title": data["title"],
        "description": data["description"],
        "nodes": len(data["nodes"]),
        "relationships": len(data["relationships"]),
        "tables": list(data["tables"].keys()),
    }


def export_graphs(scenario: str, output_dir: Path, max_communications: int) -> dict[str, Any]:
    if scenario != "fox":
        raise ValueError("Solo se soporta scenario='fox' en esta primera prueba NVL.")
    output_dir.mkdir(parents=True, exist_ok=True)

    graphs: dict[str, NvlGraph] = {}
    with connect() as driver:
        with driver.session(database="neo4j") as session:
            graphs["topology_full.json"] = path_graph(
                session,
                """
                MATCH p = (z:TopoZone)-[:CONTAINS]->(a:TopoAsset)
                RETURN p
                """,
                "Topología empresarial FOX",
                "Zonas y activos conocidos del escenario FOX. Vista de presentación, no grafo operativo completo.",
            )
            add_synthetic_zone_links(graphs["topology_full.json"])
            graphs["topology_zones_only.json"] = zones_graph(
                session,
                "Zonas FOX",
                "Relación de frontera entre zonas de la red FOX.",
            )
            zone_specs = [
                ("topology_dmz.json", "fox_zone_dmz", "Topología DMZ", "Activos conocidos contenidos en la DMZ."),
                ("topology_intranet.json", "fox_zone_intranet", "Topología INTRANET", "Activos conocidos contenidos en la intranet."),
                ("topology_internet.json", "fox_zone_internet", "Topología INTERNET EXTERNO", "Activos conocidos contenidos en la zona externa observada."),
            ]
            for filename, zone_id, title, description in zone_specs:
                graphs[filename] = path_graph(
                    session,
                    f"MATCH p = (:TopoZone {{topoId: '{zone_id}'}})-[:CONTAINS]->(:TopoAsset) RETURN p",
                    title,
                    description,
                )

            graphs["communications_full.json"] = communications_graph(
                session,
                None,
                "Comunicaciones activas hacia infraestructura conocida",
                "Relaciones agregadas srcIp -> TopoAsset con bytes, flujos, ventanas, puertos y anomalías.",
                max_communications,
            )
            graphs["communications_dmz.json"] = communications_graph(
                session,
                "fox_zone_dmz",
                "Comunicaciones activas hacia DMZ",
                "Top comunicaciones agregadas cuyo destino es un activo conocido de la DMZ.",
                max_communications,
            )
            graphs["communications_intranet.json"] = communications_graph(
                session,
                "fox_zone_intranet",
                "Comunicaciones activas hacia INTRANET",
                "Top comunicaciones agregadas cuyo destino es un activo conocido de la intranet.",
                max_communications,
            )
            graphs["communications_internet.json"] = communications_graph(
                session,
                "fox_zone_internet",
                "Comunicaciones activas hacia INTERNET EXTERNO",
                "Top comunicaciones agregadas cuyo destino es un activo conocido de internet externo.",
                max_communications,
            )

            graphs["top_anomalous_ips.json"] = table_graph(
                session,
                """
                MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
                WHERE coalesce(r.isAnomaly, false) = true
                WITH src.ip AS ip,
                  count(r) AS anomalyCount,
                  count(DISTINCT svc) AS affectedServices,
                  count(DISTINCT r.windowId) AS affectedWindows,
                  max(toFloat(r.anomalyScore)) AS maxScore,
                  avg(toFloat(r.anomalyScore)) AS meanScore
                OPTIONAL MATCH (asset:TopoAsset {ip: ip})
                OPTIONAL MATCH (zone:TopoZone)-[:CONTAINS]->(asset)
                WITH ip, asset, zone, anomalyCount, affectedServices, affectedWindows, maxScore, meanScore,
                  CASE
                    WHEN asset IS NOT NULL THEN 'activo conocido'
                    WHEN ip STARTS WITH '10.35.' THEN 'endpoint interno observado'
                    WHEN ip STARTS WITH '172.17.' THEN 'endpoint DMZ observado'
                    WHEN ip STARTS WITH '192.168.' THEN 'endpoint externo observado'
                    ELSE 'desconocido/otro'
                  END AS ipType,
                  CASE
                    WHEN asset IS NOT NULL THEN coalesce(asset.name, asset.display, asset.caption, asset.assetId, '')
                    ELSE ''
                  END AS knownName,
                  CASE
                    WHEN zone.topoId = 'fox_zone_intranet' THEN 'INTRANET'
                    WHEN zone.topoId = 'fox_zone_dmz' THEN 'DMZ'
                    WHEN zone.topoId = 'fox_zone_internet' THEN 'INTERNET EXTERNO'
                    WHEN ip STARTS WITH '10.35.' THEN 'INTRANET'
                    WHEN ip STARTS WITH '172.17.' THEN 'DMZ'
                    WHEN ip STARTS WITH '192.168.' THEN 'INTERNET EXTERNO'
                    ELSE 'OTROS'
                  END AS zoneLabel,
                  CASE WHEN asset IS NULL THEN false ELSE true END AS isKnownAsset
                RETURN ip, ipType, knownName, zoneLabel AS zone, isKnownAsset,
                  anomalyCount, affectedServices, affectedWindows, maxScore, meanScore
                ORDER BY anomalyCount DESC, maxScore DESC
                LIMIT 20
                """,
                "Top IPs con anomalías GNN",
                "Tabla de IPs origen priorizadas por número de relaciones anómalas y score.",
                "topAnomalousIps",
            )
            graphs["top_anomalous_windows.json"] = table_graph(
                session,
                """
                MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
                WHERE coalesce(r.isAnomaly, false) = true
                WITH r.windowId AS windowId,
                  count(r) AS anomalyCount,
                  count(DISTINCT src) AS suspiciousDevices,
                  count(DISTINCT svc) AS affectedServices,
                  max(toFloat(r.anomalyScore)) AS maxScore,
                  avg(toFloat(r.anomalyScore)) AS meanScore
                WITH windowId, anomalyCount, suspiciousDevices, affectedServices, maxScore, meanScore,
                  CASE
                    WHEN windowId =~ 'fox_[0-9]{8}_[0-9]{6}' THEN
                      substring(windowId, 4, 4) + '-' +
                      substring(windowId, 8, 2) + '-' +
                      substring(windowId, 10, 2) + ' ' +
                      substring(windowId, 13, 2) + ':' +
                      substring(windowId, 15, 2) + ':' +
                      substring(windowId, 17, 2)
                    ELSE windowId
                  END AS fechaHora
                RETURN fechaHora, windowId, anomalyCount, suspiciousDevices, affectedServices, maxScore, meanScore
                ORDER BY anomalyCount DESC, maxScore DESC
                LIMIT 20
                """,
                "Top ventanas anómalas GNN",
                "Tabla de ventanas temporales con mayor concentración de relaciones anómalas.",
                "topAnomalousWindows",
            )

    summary_items = [write_graph(output_dir / filename, graph) for filename, graph in graphs.items()]
    index = {
        "scenario": scenario,
        "generatedAt": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "maxCommunications": max_communications,
        "graphs": summary_items,
        "validation": "NEO4J NVL GRAPH EXPORT OK",
    }
    (output_dir / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=2), encoding="utf-8")
    return index


def main() -> None:
    parser = argparse.ArgumentParser(description="Exporta grafos de presentacion Neo4j a JSON para Neo4j NVL.")
    parser.add_argument("--scenario", default="fox")
    parser.add_argument("--max-communications", type=int, default=100)
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    index = export_graphs(args.scenario, output_dir, args.max_communications)
    print(json.dumps(index, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
