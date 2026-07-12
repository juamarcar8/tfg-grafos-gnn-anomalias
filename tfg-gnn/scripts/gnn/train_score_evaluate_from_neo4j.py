from __future__ import annotations

import argparse
import html
import json
import math
import shutil
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pandas as pd

import train_score_evaluate_netflow as original


ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data" / "gnn" / "neo4j_to_pyg" / "fox_fold3"
MODEL_DIR = ROOT / "models" / "neo4j_gnn_v2_netflow" / "fox_fold3_pre_attack_train"
REPORT_DIR = ROOT / "data" / "reports" / "neo4j_to_pyg" / "fox_fold3"
ORIGINAL_DATA_DIR = ROOT / "data" / "gnn" / "netflow_fox" / "folds" / "fold_03_pre_attack_train"
ORIGINAL_MODEL_DIR = ROOT / "models" / "fox_gnn_v2_netflow" / "folds" / "fold_03_pre_attack_train"
VALIDATION_CSV = ROOT / "data" / "processed" / "fox" / "validacion_fox.csv"

FOLD3_TRAIN_START = "2022-01-15T00:00:00"
FOLD3_TRAIN_END = "2022-01-17T09:04:45"
FOLD3_TEST_START = "2022-01-17T09:04:46"
FOLD3_TEST_END = "2022-01-19T23:59:59"
FOX_ATTACKER_IP = "192.168.130.77"


def clean_json(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): clean_json(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean_json(v) for v in value]
    if isinstance(value, tuple):
        return [clean_json(v) for v in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating, float)):
        if not math.isfinite(float(value)):
            return None
        return float(value)
    if isinstance(value, (pd.Timestamp, datetime)):
        return value.isoformat()
    if pd.isna(value) if not isinstance(value, (str, bytes, bool, type(None))) else False:
        return None
    return value


def unique_join(values: pd.Series, max_items: int = 8) -> str:
    cleaned: list[str] = []
    for value in values.dropna().astype(str):
        value = value.strip()
        if value and value.lower() not in {"nan", "none", "benign"} and value not in cleaned:
            cleaned.append(value)
        if len(cleaned) >= max_items:
            break
    return ";".join(cleaned)


def load_extracted_inputs(validation_csv: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    relation_path = DATA_DIR / "neo4j_relation_windows_full.csv"
    if not relation_path.exists():
        raise FileNotFoundError(f"Falta extracción Neo4j: {relation_path}")
    if not validation_csv.exists():
        raise FileNotFoundError(validation_csv)
    relation_edges = pd.read_csv(
        relation_path,
        parse_dates=["window_start", "window_end", "first_seen", "last_seen"],
    )
    validation = pd.read_csv(validation_csv, parse_dates=["start_time"])
    return relation_edges, validation


def normalize_extracted_relation_windows(netflow: pd.DataFrame) -> pd.DataFrame:
    required = {
        "window_id",
        "window_start",
        "window_end",
        "src_ip",
        "dst_ip",
        "dst_port",
        "protocol",
        "serviceId",
        "flows",
        "total_bytes",
        "total_packets",
        "bytes_src_to_dst",
        "bytes_dst_to_src",
        "packets_src_to_dst",
        "packets_dst_to_src",
        "duration_sec",
        "avg_bytes_per_flow",
        "avg_packets_per_flow",
        "source_tcp_complete",
        "source_tcp_nocomplete",
        "source_udp_complete",
        "first_seen",
        "last_seen",
        "relation_frequency_prior",
        "src_fanout_prior",
        "dst_service_indegree_prior",
        "is_relation_first_seen",
        "validationJoinKey",
    }
    missing = sorted(required - set(netflow.columns))
    if missing:
        raise RuntimeError(f"La extracción Neo4j no contiene columnas necesarias para el modelo: {missing}")
    df = netflow.copy()
    for col in ["window_start", "window_end", "first_seen", "last_seen"]:
        df[col] = pd.to_datetime(df[col], errors="coerce")
    df["dst_port"] = pd.to_numeric(df["dst_port"], errors="coerce").fillna(0).astype("int64")
    for col in [
        "flows",
        "total_bytes",
        "total_packets",
        "bytes_src_to_dst",
        "bytes_dst_to_src",
        "packets_src_to_dst",
        "packets_dst_to_src",
        "duration_sec",
        "avg_bytes_per_flow",
        "avg_packets_per_flow",
        "relation_frequency_prior",
        "src_fanout_prior",
        "dst_service_indegree_prior",
        "is_relation_first_seen",
    ]:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0)
    for col in ["source_tcp_complete", "source_tcp_nocomplete", "source_udp_complete"]:
        df[col] = df[col].astype(str).str.lower().isin({"true", "1", "yes", "y"}).astype(int)
    if "edge_id" not in df.columns:
        df = df.sort_values(["window_start", "src_ip", "serviceId"]).reset_index(drop=True)
        df["edge_id"] = [f"edge_{i:06d}" for i in range(len(df))]
    return df


def build_ground_truth_from_validation(_: pd.DataFrame, validation: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    required = {"window_id", "src_ip", "dst_ip", "dst_port", "protocol", "is_malicious", "is_attacker_flow"}
    missing = sorted(required - set(validation.columns))
    if missing:
        raise RuntimeError(f"validacion_fox.csv no contiene columnas requeridas: {missing}")
    flow = validation.copy()
    flow["is_malicious"] = original.bool_series(flow["is_malicious"])
    flow["is_attacker_flow"] = original.bool_series(flow["is_attacker_flow"])
    if "label" not in flow.columns:
        flow["label"] = ""
    if "attack_phase" not in flow.columns:
        flow["attack_phase"] = ""
    flow["attack_phase"] = flow["attack_phase"].fillna("").astype(str)
    inferred = flow["label"].fillna("").astype(str).map(original.infer_attack_phase_from_label)
    flow["attack_phase"] = np.where(flow["attack_phase"].str.strip() == "", inferred, flow["attack_phase"])
    flow["ground_truth_anomaly"] = flow["is_malicious"] | flow["is_attacker_flow"]
    flow["dst_port"] = pd.to_numeric(flow["dst_port"], errors="coerce").fillna(0).astype("int64")
    flow["protocol"] = flow["protocol"].astype(str).str.lower()
    flow["serviceId"] = flow["dst_ip"].astype(str) + ":" + flow["dst_port"].astype(str) + "/" + flow["protocol"].astype(str)
    flow["validationJoinKey"] = (
        flow["window_id"].astype(str)
        + "|"
        + flow["src_ip"].astype(str)
        + "|"
        + flow["dst_ip"].astype(str)
        + "|"
        + flow["dst_port"].astype(str)
        + "|"
        + flow["protocol"].astype(str)
    )
    if "window_start" not in flow.columns:
        flow["window_start"] = pd.to_datetime(flow["start_time"], errors="coerce").dt.floor("min")
    rel_truth = (
        flow.groupby("validationJoinKey", as_index=False)
        .agg(
            ground_truth_anomaly=("ground_truth_anomaly", "max"),
            malicious_flows_eval=("is_malicious", "sum"),
            attacker_flows_eval=("is_attacker_flow", "sum"),
            label_summary=("label", unique_join),
            attack_phase=("attack_phase", unique_join),
        )
    )
    return rel_truth, flow


def force_output_dirs(output_subdir: str | None) -> tuple[Path, Path, bool]:
    _ = output_subdir
    return DATA_DIR, MODEL_DIR, True


def suppress_original_fold_report(*_: Any, **__: Any) -> dict:
    return {}


def copy_if_exists(src: Path, dst: Path) -> None:
    if src.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def phase_recall_value(path: Path, phase: str) -> float | None:
    if not path.exists():
        return None
    df = pd.read_csv(path)
    phase_col = "phase" if "phase" in df.columns else "attack_phase"
    if phase_col not in df.columns or "recall" not in df.columns:
        return None
    row = df[df[phase_col].astype(str) == phase]
    if row.empty:
        return None
    return float(row.iloc[0]["recall"])


def load_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def comparison_row(source: str, summary: dict[str, Any], phase_csv: Path) -> dict[str, Any]:
    metrics = summary.get("metrics", {})
    confusion = summary.get("confusionMatrix", {})
    return {
        "source": source,
        "train_edges": summary.get("train_edges"),
        "train_windows": metrics.get("train_windows") or summary.get("train_windows"),
        "test_edges": summary.get("test_edges") or metrics.get("test_edges"),
        "test_windows": metrics.get("test_windows") or summary.get("test_windows"),
        "threshold": summary.get("threshold") or metrics.get("anomaly_threshold"),
        "precision": summary.get("precision") or metrics.get("precision"),
        "recall": summary.get("recall") or metrics.get("recall"),
        "f1": summary.get("f1") or summary.get("f1_score") or metrics.get("f1_score"),
        "pr_auc": summary.get("pr_auc") or metrics.get("pr_auc"),
        "roc_auc": summary.get("roc_auc") or metrics.get("roc_auc"),
        "TP": confusion.get("true_positives") or metrics.get("true_positives"),
        "FP": confusion.get("false_positives") or metrics.get("false_positives"),
        "TN": confusion.get("true_negatives") or metrics.get("true_negatives"),
        "FN": confusion.get("false_negatives") or metrics.get("false_negatives"),
        "dnsteal_recall": phase_recall_value(phase_csv, "dnsteal"),
        "network_scans_recall": phase_recall_value(phase_csv, "network_scans"),
        "service_scans_recall": phase_recall_value(phase_csv, "service_scans"),
        "dirb_recall": phase_recall_value(phase_csv, "dirb"),
        "cracking_recall": phase_recall_value(phase_csv, "cracking"),
    }


def write_comparison(summary: dict[str, Any]) -> dict[str, Any]:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    original_summary = load_json(ORIGINAL_MODEL_DIR / "training_summary.json")
    current_summary = summary
    rows = [
        comparison_row("csv_python_original_fold3", original_summary, ORIGINAL_DATA_DIR / "phase_recall.csv"),
        comparison_row("neo4j_to_pyg_fold3", current_summary, DATA_DIR / "phase_recall.csv"),
    ]
    df = pd.DataFrame(rows)
    csv_path = REPORT_DIR / "neo4j_vs_csv_fold3_comparison.csv"
    md_path = REPORT_DIR / "neo4j_vs_csv_fold3_comparison.md"
    json_path = REPORT_DIR / "neo4j_vs_csv_fold3_comparison.json"
    df.to_csv(csv_path, index=False)
    md_lines = [
        "# Comparación Fold 3: CSV/Python vs Neo4j/PyG",
        "",
        "| Source | Train edges | Test edges | Threshold | Precision | Recall | F1 | PR-AUC | ROC-AUC | TP | FP | TN | FN | dnsteal | network_scans | service_scans | dirb | cracking |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        md_lines.append(
            "| {source} | {train_edges} | {test_edges} | {threshold} | {precision} | {recall} | {f1} | {pr_auc} | {roc_auc} | {TP} | {FP} | {TN} | {FN} | {dnsteal_recall} | {network_scans_recall} | {service_scans_recall} | {dirb_recall} | {cracking_recall} |".format(**{k: clean_json(v) for k, v in row.items()})
        )
    interpretation = {
        "sourceRows": rows,
        "thresholdDelta": (rows[1]["threshold"] - rows[0]["threshold"]) if rows[0]["threshold"] is not None and rows[1]["threshold"] is not None else None,
        "f1Delta": (rows[1]["f1"] - rows[0]["f1"]) if rows[0]["f1"] is not None and rows[1]["f1"] is not None else None,
        "recallDelta": (rows[1]["recall"] - rows[0]["recall"]) if rows[0]["recall"] is not None and rows[1]["recall"] is not None else None,
        "conclusion": "La prueba Neo4j -> PyG valida la arquitectura operativa si los conteos y métricas se mantienen en el mismo orden que Fold 3 original.",
        "csvPath": str(csv_path),
        "markdownPath": str(md_path),
        "jsonPath": str(json_path),
    }
    md_lines.extend(["", "## Interpretación", "", interpretation["conclusion"], ""])
    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    json_path.write_text(json.dumps(clean_json(interpretation), indent=2, ensure_ascii=False), encoding="utf-8")
    return {"csv": str(csv_path), "markdown": str(md_path), "json": str(json_path), "rows": rows}


def write_executive_summary(summary: dict[str, Any], comparison: dict[str, Any]) -> dict[str, str]:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    phrase = (
        "Durante la fase experimental se construyó el grafo directamente en Python/PyTorch Geometric para controlar con precisión las particiones temporales, las features y la auditoría de leakage. "
        "Una vez validado el modelo, se incorpora Neo4j como repositorio operativo del grafo temporal, desde el que se extraen las relaciones y atributos necesarios para entrenar o inferir con PyTorch Geometric."
    )
    metrics = summary.get("metrics", {})
    lines = [
        "# Resumen ejecutivo Neo4j -> PyG",
        "",
        phrase,
        "",
        "Neo4j no sustituye a PyTorch Geometric: actúa como repositorio central del grafo temporal. El entrenamiento y la inferencia siguen ejecutándose fuera de Neo4j, con la misma arquitectura `pyg_gnn_v2_netflow` y las mismas features de tráfico/estructura.",
        "",
        "## Resultado de la prueba",
        "",
        f"- Modelo: `{summary.get('modelType')}`",
        f"- Train: `{summary.get('trainPeriodStart')}` -> `{summary.get('trainPeriodEnd')}`",
        f"- Test: `{summary.get('testPeriodStart')}` -> `{summary.get('testPeriodEnd')}`",
        f"- Relation-windows evaluadas: `{summary.get('scoredRelationWindows')}`",
        f"- Threshold: `{summary.get('threshold')}`",
        f"- Precision: `{metrics.get('precision')}`",
        f"- Recall: `{metrics.get('recall')}`",
        f"- F1: `{metrics.get('f1_score')}`",
        f"- PR-AUC: `{metrics.get('pr_auc')}`",
        f"- ROC-AUC: `{metrics.get('roc_auc')}`",
        "",
        "## Conclusión",
        "",
        "Esta prueba permite defender la arquitectura final `Neo4j -> PyG -> resultados` sin recalcular todos los folds ni los experimentos cross-scenario. Los experimentos previos validan el modelo; esta ejecución valida la operacionalización desde Neo4j.",
        "",
        f"Comparación detallada: `{comparison.get('markdown')}`",
    ]
    md_path = REPORT_DIR / "neo4j_to_pyg_executive_summary.md"
    html_path = REPORT_DIR / "neo4j_to_pyg_executive_summary.html"
    md_path.write_text("\n".join(lines), encoding="utf-8")
    body = "\n".join(
        f"<p>{html.escape(line)}</p>" if line and not line.startswith("#") and not line.startswith("-") else (
            f"<h1>{html.escape(line[2:])}</h1>" if line.startswith("# ") else (
                f"<h2>{html.escape(line[3:])}</h2>" if line.startswith("## ") else (
                    f"<li>{html.escape(line[2:])}</li>" if line.startswith("- ") else ""
                )
            )
        )
        for line in lines
    )
    html_path.write_text(
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"><title>Neo4j a PyG</title>"
        "<style>body{font-family:Arial,sans-serif;max-width:980px;margin:32px auto;line-height:1.55;color:#1f2937}code{background:#eef2f7;padding:2px 5px;border-radius:4px}li{margin:6px 0}</style>"
        "</head><body>" + body + "</body></html>",
        encoding="utf-8",
    )
    return {"markdown": str(md_path), "html": str(html_path)}


def write_required_aliases(summary: dict[str, Any]) -> dict[str, str]:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    copies = {
        "scores": (DATA_DIR / "gnn_scores_test.csv", DATA_DIR / "neo4j_fold3_scores.csv"),
        "metrics": (DATA_DIR / "gnn_metrics_test.json", DATA_DIR / "neo4j_fold3_metrics.json"),
        "phaseRecall": (DATA_DIR / "phase_recall.csv", DATA_DIR / "neo4j_fold3_phase_recall.csv"),
        "errorSummary": (DATA_DIR / "error_analysis_summary.json", DATA_DIR / "neo4j_fold3_error_summary.json"),
        "leakageAudit": (DATA_DIR / "leakage_audit.json", DATA_DIR / "neo4j_fold3_leakage_audit.json"),
        "trainingSummary": (DATA_DIR / "training_summary.json", DATA_DIR / "neo4j_fold3_training_summary.json"),
    }
    artifacts: dict[str, str] = {}
    for key, (src, dst) in copies.items():
        copy_if_exists(src, dst)
        artifacts[key] = str(dst)
    periods = summary.get("periodMetrics", {})
    rows = []
    for name, metrics in periods.items():
        if isinstance(metrics, dict):
            row = {"block": name}
            row.update(metrics)
            rows.append(row)
    block_path = DATA_DIR / "neo4j_fold3_block_metrics.csv"
    pd.DataFrame(rows).to_csv(block_path, index=False)
    artifacts["blockMetrics"] = str(block_path)
    return artifacts


def patch_original_module() -> None:
    original.DATA_DIR = DATA_DIR
    original.MODEL_DIR = MODEL_DIR
    original.load_inputs = load_extracted_inputs
    original.build_relation_windows = normalize_extracted_relation_windows
    original.build_ground_truth = build_ground_truth_from_validation
    original.resolve_output_dirs = force_output_dirs
    original.write_fold_report = suppress_original_fold_report


def build_args(parsed: argparse.Namespace) -> SimpleNamespace:
    exclude_ips = parsed.exclude_ip or [FOX_ATTACKER_IP]
    return SimpleNamespace(
        model_type="pyg_gnn_v2_netflow",
        run_id=parsed.run_id or "neo4j_fold3_pre_attack_train",
        fold_id=parsed.fold_id or "neo4j_fold3",
        train_start=parsed.train_start,
        train_end=parsed.train_end,
        test_start=parsed.test_start,
        test_end=parsed.test_end,
        exclude_ip=exclude_ips,
        validation_csv=parsed.validation_csv,
        threshold_method="train_percentile",
        threshold_percentile=99.0,
        output_subdir=None,
        import_to_neo4j=False,
        update_active_model=False,
        epochs=parsed.epochs,
        patience=parsed.patience,
        hidden_dim=64,
        embedding_dim=32,
        decoder_hidden_dim=96,
        dropout=0.15,
        learning_rate=0.001,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Entrena/evalúa FOX Fold 3 usando relation-windows extraídas desde Neo4j.")
    parser.add_argument("--scenario", default="fox")
    parser.add_argument("--fold", default="fold3")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--fold-id", default="neo4j_fold3")
    parser.add_argument("--train-start", default=FOLD3_TRAIN_START)
    parser.add_argument("--train-end", default=FOLD3_TRAIN_END)
    parser.add_argument("--test-start", default=FOLD3_TEST_START)
    parser.add_argument("--test-end", default=FOLD3_TEST_END)
    parser.add_argument("--exclude-ip", action="append", default=[])
    parser.add_argument("--validation-csv", default=str(VALIDATION_CSV.relative_to(ROOT)))
    parser.add_argument("--epochs", type=int, default=50)
    parser.add_argument("--patience", type=int, default=8)
    args = parser.parse_args()
    if args.scenario != "fox" or args.fold != "fold3":
        raise ValueError("Esta prueba solo soporta --scenario fox --fold fold3.")
    patch_original_module()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    summary = original.train_and_score(build_args(args))
    aliases = write_required_aliases(summary)
    comparison = write_comparison(summary)
    executive = write_executive_summary(summary, comparison)
    summary["neo4jToPygArtifacts"] = aliases
    summary["neo4jVsCsvComparison"] = comparison
    summary["neo4jToPygExecutiveSummary"] = executive
    summary["neo4jWritePerformed"] = False
    summary["activeModelTypeUpdated"] = False
    summary["generatedAt"] = datetime.now(timezone.utc).isoformat()
    out = DATA_DIR / "neo4j_fold3_training_summary.json"
    out.write_text(json.dumps(clean_json(summary), indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(clean_json(summary), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
