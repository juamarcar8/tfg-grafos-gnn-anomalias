from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from neo4j import GraphDatabase


ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "data" / "alerts"
SUMMARY_JSON = OUT_DIR / "gnn_discord_summary.json"


def query(session, cypher: str, **params) -> list[dict]:
    return [record.data() for record in session.run(cypher, **params)]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", default="offline_summary", choices=["offline_summary", "realtime_like"])
    parser.add_argument("--notify-and-mark", action="store_true")
    parser.add_argument("--limit", type=int, default=5)
    args = parser.parse_args()

    uri = os.getenv("NEO4J_URI", "bolt://TFG-neo4j:7687")
    user = os.getenv("NEO4J_USER", "neo4j")
    password = os.getenv("NEO4J_PASSWORD")
    if not password:
        raise RuntimeError("NEO4J_PASSWORD is required; no password is hardcoded by this script.")

    driver = GraphDatabase.driver(uri, auth=(user, password))
    with driver.session() as session:
        global_summary = query(
            session,
            """
            MATCH ()-[r:OBSERVED_IN_WINDOW]->()
            RETURN
              coalesce(r.gnnModelType, 'unknown') AS modelType,
              count(r) AS evaluatedRelationships,
              sum(CASE WHEN coalesce(r.isAnomaly,false) THEN 1 ELSE 0 END) AS anomalyRelationships,
              max(coalesce(r.anomalyScore,0.0)) AS maxAnomalyScore,
              avg(coalesce(r.anomalyScore,0.0)) AS meanAnomalyScore,
              sum(CASE WHEN coalesce(r.isAnomaly,false) THEN coalesce(r.totalBytes,0) ELSE 0 END) AS anomalousBytes
            ORDER BY evaluatedRelationships DESC
            LIMIT 1
            """,
        )
        top_ips = query(
            session,
            """
            MATCH (d:Device)-[r:OBSERVED_IN_WINDOW]->(:Service)
            WHERE coalesce(r.isAnomaly,false) = true
            RETURN d.ip AS ip, count(r) AS anomalies, max(r.anomalyScore) AS maxScore, sum(coalesce(r.totalBytes,0)) AS bytes
            ORDER BY anomalies DESC, maxScore DESC
            LIMIT $limit
            """,
            limit=args.limit,
        )
        top_services = query(
            session,
            """
            MATCH (:Device)-[r:OBSERVED_IN_WINDOW]->(s:Service)
            WHERE coalesce(r.isAnomaly,false) = true
            RETURN s.id AS serviceId, count(r) AS anomalies, max(r.anomalyScore) AS maxScore, sum(coalesce(r.totalBytes,0)) AS bytes
            ORDER BY anomalies DESC, maxScore DESC
            LIMIT $limit
            """,
            limit=args.limit,
        )
        top_rels = query(
            session,
            """
            MATCH (d:Device)-[r:OBSERVED_IN_WINDOW]->(s:Service)
            WHERE coalesce(r.isAnomaly,false) = true
            RETURN d.ip AS srcIp, s.id AS serviceId, r.windowId AS windowId, r.anomalyScore AS score, r.totalBytes AS bytes
            ORDER BY score DESC
            LIMIT $limit
            """,
            limit=args.limit,
        )
        top_windows = query(
            session,
            """
            MATCH (:Device)-[r:OBSERVED_IN_WINDOW]->(:Service)
            WHERE coalesce(r.isAnomaly,false) = true
            RETURN r.windowId AS windowId, count(r) AS anomalies, max(r.anomalyScore) AS maxScore
            ORDER BY anomalies DESC, maxScore DESC
            LIMIT $limit
            """,
            limit=args.limit,
        )
        if args.notify_and_mark:
            session.run(
                """
                MATCH ()-[r:OBSERVED_IN_WINDOW]->()
                WHERE coalesce(r.isAnomaly,false) = true AND r.notifiedAt IS NULL
                SET r.notifiedAt = datetime()
                """
            )

    driver.close()
    summary = global_summary[0] if global_summary else {}
    model_type = summary.get("modelType", "unknown")
    lines = [
        "🚨 Informe GNN - resumen de anomalías",
        f"Modelo activo: {model_type}",
        f"Relaciones evaluadas: {summary.get('evaluatedRelationships', 0)}",
        f"Relaciones anómalas: {summary.get('anomalyRelationships', 0)}",
        f"Score máximo: {summary.get('maxAnomalyScore', 0)}",
        "",
        "Top IPs sospechosas:",
    ]
    for row in top_ips:
        suffix = " (IP atacante conocida en ground truth; solo validación/explicación)" if row.get("ip") == "192.168.130.77" else ""
        lines.append(f"- {row.get('ip')} | anomalías={row.get('anomalies')} | maxScore={row.get('maxScore')}{suffix}")
    lines.append("")
    lines.append("Top servicios sospechosos:")
    for row in top_services:
        lines.append(f"- {row.get('serviceId')} | anomalías={row.get('anomalies')} | maxScore={row.get('maxScore')}")

    result = {
        "status": "ok",
        "mode": args.mode,
        "notifyAndMark": bool(args.notify_and_mark),
        "modelType": model_type,
        "evaluatedRelationships": summary.get("evaluatedRelationships", 0),
        "anomalyRelationships": summary.get("anomalyRelationships", 0),
        "topSuspiciousIps": top_ips,
        "topSuspiciousServices": top_services,
        "topSuspiciousRelations": top_rels,
        "topAnomalyWindows": top_windows,
        "discordMessage": "\n".join(lines),
        "validation": "GNN DISCORD SUMMARY OK",
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARY_JSON.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

