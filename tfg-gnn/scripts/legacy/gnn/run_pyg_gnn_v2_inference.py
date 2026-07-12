from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.legacy.gnn.prepare_pyg_dataset_from_csv import INFERENCE_EDGES_CSV, ROOT, file_info, write_json
from scripts.legacy.gnn.prepare_pyg_v2_dataset_from_csv import PYG_V2_DATA_PT, PYG_V2_DATASET_SUMMARY_JSON
from scripts.legacy.gnn.run_pyg_gnn_inference import average_precision_score, error_stats, parse_bool, top_counts
from scripts.legacy.gnn.train_pyg_gnn_v2_model import (
    ANOMALY_THRESHOLD_JSON,
    MODEL_DIR,
    MODEL_PT,
    TRAINING_CONFIG_JSON,
    EdgeAwareGraphAutoencoderV2,
)


SCORES_CSV = ROOT / "data" / "gnn" / "fox_graph" / "pyg_gnn_v2_anomaly_scores.csv"
INFERENCE_SUMMARY_JSON = ROOT / "data" / "gnn" / "fox_graph" / "pyg_gnn_v2_inference_summary.json"
THRESHOLD_SWEEP_JSON = ROOT / "data" / "gnn" / "fox_graph" / "pyg_gnn_v2_threshold_sweep.json"


def read_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def torch_load(path: Path):
    try:
        return torch.load(path, map_location="cpu", weights_only=False)
    except TypeError:
        return torch.load(path, map_location="cpu")


def validate_required_files() -> None:
    missing = [
        str(path)
        for path in [
            PYG_V2_DATA_PT,
            PYG_V2_DATASET_SUMMARY_JSON,
            MODEL_PT,
            TRAINING_CONFIG_JSON,
            ANOMALY_THRESHOLD_JSON,
            INFERENCE_EDGES_CSV,
        ]
        if not path.exists()
    ]
    if missing:
        raise FileNotFoundError(f"Faltan artefactos para inferencia PyG v2: {missing}")


def load_model(training_config: dict, checkpoint: dict, data):
    model = EdgeAwareGraphAutoencoderV2(
        node_feature_dim=int(data.x.shape[1]),
        edge_feature_dim=int(data.inference_score_edge_attr.shape[1]),
        hidden_dim=int(training_config["hidden_dim"]),
        embedding_dim=int(training_config["embedding_dim"]),
        decoder_hidden_dim=int(training_config["decoder_hidden_dim"]),
        dropout=float(training_config["dropout"]),
        conv_type=str(training_config["conv_type"]),
    )
    state = checkpoint.get("model_state_dict", checkpoint)
    model.load_state_dict(state)
    model.eval()
    return model


def compute_reconstruction_errors(model, data, batch_size: int = 16384) -> np.ndarray:
    errors = []
    with torch.no_grad():
        z = model.encode(data.x, data.edge_index, data.edge_attr)
        edge_count = int(data.inference_score_edge_index.shape[1])
        for start in range(0, edge_count, batch_size):
            end = min(start + batch_size, edge_count)
            edge_index_batch = data.inference_score_edge_index[:, start:end]
            target = data.inference_score_edge_attr[start:end]
            reconstruction = model.decode_edges(z, edge_index_batch)
            batch_errors = torch.mean((reconstruction - target) ** 2, dim=1)
            errors.append(batch_errors.detach().cpu())
    return torch.cat(errors).numpy().astype(np.float64)


def build_eval_metrics(df: pd.DataFrame, threshold: float | None = None) -> dict:
    if "evalIsMalicious" not in df.columns:
        return {"available": False, "reason": "evalIsMalicious no existe."}
    y_true = df["evalIsMalicious"].apply(parse_bool).to_numpy(dtype=bool)
    if threshold is None:
        y_pred = df["isAnomaly"].to_numpy(dtype=bool)
    else:
        y_pred = df["reconstructionError"].to_numpy(dtype=np.float64) >= float(threshold)
    scores = df["reconstructionError"].to_numpy(dtype=np.float64)
    tp = int(np.logical_and(y_pred, y_true).sum())
    fp = int(np.logical_and(y_pred, ~y_true).sum())
    tn = int(np.logical_and(~y_pred, ~y_true).sum())
    fn = int(np.logical_and(~y_pred, y_true).sum())
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "available": True,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "prAuc": average_precision_score(y_true, scores),
    }


def threshold_sweep(scores_df: pd.DataFrame, thresholds_by_percentile: dict[str, float]) -> list[dict]:
    rows = []
    total_rows = int(len(scores_df))
    for percentile_text, threshold in sorted(((float(k), float(v)) for k, v in thresholds_by_percentile.items()), key=lambda item: item[0]):
        y_pred = scores_df["reconstructionError"].to_numpy(dtype=np.float64) >= threshold
        anomaly_rows = int(y_pred.sum())
        tmp_df = scores_df.copy()
        tmp_df["isAnomaly"] = y_pred
        metrics = build_eval_metrics(tmp_df, threshold)
        rows.append(
            {
                "thresholdPercentile": float(percentile_text),
                "threshold": float(threshold),
                "anomalyRows": anomaly_rows,
                "anomalyRate": float(anomaly_rows / total_rows if total_rows else 0.0),
                "precision": metrics.get("precision"),
                "recall": metrics.get("recall"),
                "f1": metrics.get("f1"),
                "prAuc": metrics.get("prAuc"),
                "true_positives": metrics.get("true_positives"),
                "false_positives": metrics.get("false_positives"),
                "true_negatives": metrics.get("true_negatives"),
                "false_negatives": metrics.get("false_negatives"),
            }
        )
    return rows


def build_scores_dataframe(source_df: pd.DataFrame, reconstruction_errors: np.ndarray, threshold: float, threshold_percentile: float) -> pd.DataFrame:
    scores_df = source_df.copy()
    scores_df["relationshipId"] = scores_df.get("relationshipId", scores_df.get("edgeId", scores_df.index.astype(str))).astype(str)
    scores_df["reconstructionError"] = reconstruction_errors
    scores_df["threshold"] = float(threshold)
    scores_df["anomalyThreshold"] = float(threshold)
    scores_df["thresholdPercentile"] = float(threshold_percentile)
    scores_df["anomalyScore"] = scores_df["reconstructionError"] / float(threshold)
    scores_df["isAnomaly"] = scores_df["reconstructionError"] >= float(threshold)
    scores_df["modelType"] = "pyg_gnn_v2"
    if "dominantLabel" in scores_df.columns and "label" not in scores_df.columns:
        scores_df["label"] = scores_df["dominantLabel"]
    if "dominantAttackPhase" in scores_df.columns and "phase" not in scores_df.columns:
        scores_df["phase"] = scores_df["dominantAttackPhase"]

    output_columns = [
        "relationshipId",
        "edgeId",
        "srcNodeId",
        "dstNodeId",
        "windowId",
        "srcIp",
        "dstIp",
        "serviceId",
        "dstPort",
        "proto",
        "flows",
        "totalBytes",
        "totalPackets",
        "reconstructionError",
        "anomalyScore",
        "isAnomaly",
        "threshold",
        "anomalyThreshold",
        "thresholdPercentile",
        "modelType",
        "maliciousFlows",
        "attackerFlows",
        "label",
        "phase",
        "dominantLabel",
        "dominantAttackPhase",
        "timelinePhase",
        "evalIsMalicious",
        "evalIsAttackerRelated",
        "trainEligibleFlows",
    ]
    available = [column for column in output_columns if column in scores_df.columns]
    return scores_df[available]


def run_inference() -> dict:
    start = time.time()
    validate_required_files()
    dataset_summary = read_json(PYG_V2_DATASET_SUMMARY_JSON)
    training_config = read_json(TRAINING_CONFIG_JSON)
    threshold_payload = read_json(ANOMALY_THRESHOLD_JSON)
    checkpoint = torch_load(MODEL_PT)
    data = torch_load(PYG_V2_DATA_PT)
    source_df = pd.read_csv(INFERENCE_EDGES_CSV)

    if dataset_summary.get("validation") != "PYG V2 DATASET OK":
        raise RuntimeError("pyg_dataset_v2_summary.json no tiene validation PYG V2 DATASET OK.")
    if training_config.get("uses_message_passing") is not True:
        raise RuntimeError("training_config no confirma uses_message_passing=true.")
    if training_config.get("forbidden_feature_columns_used"):
        raise RuntimeError(f"training_config contiene features prohibidas: {training_config.get('forbidden_feature_columns_used')}")
    if int(data.inference_score_edge_index.shape[1]) != int(len(source_df)):
        raise RuntimeError("El número de aristas PyG v2 de inferencia no coincide con gnn_inference_edges.csv.")

    threshold = float(threshold_payload.get("threshold", 0))
    threshold_percentile = float(threshold_payload.get("thresholdPercentile", threshold_payload.get("percentile", 99.0)))
    thresholds_by_percentile = threshold_payload.get("thresholds_by_percentile", {})
    if not np.isfinite(threshold) or threshold <= 0:
        raise RuntimeError(f"Threshold PyG v2 inválido: {threshold}")

    model = load_model(training_config, checkpoint, data)
    reconstruction_errors = compute_reconstruction_errors(model, data)
    scores_df = build_scores_dataframe(source_df, reconstruction_errors, threshold, threshold_percentile)
    SCORES_CSV.parent.mkdir(parents=True, exist_ok=True)
    scores_df.to_csv(SCORES_CSV, index=False)

    sweep_rows = threshold_sweep(scores_df, thresholds_by_percentile)
    write_json(
        THRESHOLD_SWEEP_JSON,
        {
            "status": "ok",
            "modelType": "pyg_gnn_v2",
            "activeThresholdPercentile": threshold_percentile,
            "selectionUsesLabels": False,
            "rows": sweep_rows,
        },
    )

    anomaly_df = scores_df[scores_df["isAnomaly"]]
    total_rows = int(len(scores_df))
    anomaly_rows = int(len(anomaly_df))
    anomaly_rate = anomaly_rows / total_rows if total_rows else 0.0
    eval_metrics = build_eval_metrics(scores_df)
    elapsed = round(time.time() - start, 3)

    summary = {
        "status": "ok",
        "step": "run_pyg_gnn_v2_inference",
        "modelType": "pyg_gnn_v2",
        "model_type": "pyg_gnn_v2",
        "input_csv": str(INFERENCE_EDGES_CSV),
        "rowsScored": total_rows,
        "totalRows": total_rows,
        "anomalyRows": anomaly_rows,
        "anomalyRate": float(anomaly_rate),
        "threshold": float(threshold),
        "thresholdPercentile": float(threshold_percentile),
        "thresholds_by_percentile": thresholds_by_percentile,
        "thresholdSweepAvailable": True,
        "precision": eval_metrics.get("precision"),
        "recall": eval_metrics.get("recall"),
        "f1": eval_metrics.get("f1"),
        "prAuc": eval_metrics.get("prAuc"),
        "metrics": {
            "reconstruction_error": error_stats(reconstruction_errors),
            "evaluation": eval_metrics,
            "threshold_sweep": sweep_rows,
        },
        "topAnomalyLabels": top_counts(anomaly_df, "label"),
        "topAnomalyAttackPhases": top_counts(anomaly_df, "phase"),
        "usesPytorchGeometric": True,
        "usesTorchGeometricData": True,
        "usesMessagePassing": True,
        "usesEdgeIndex": True,
        "usesEdgeAttrInMessagePassing": bool(training_config.get("uses_edge_attr_in_message_passing")),
        "usesCleanTrainMessageGraph": True,
        "messageGraphSource": "clean_train_edges_only",
        "forbiddenFeatureColumnsUsed": [],
        "quality": {
            "labels_used_as_features": False,
            "attacker_role_used_as_feature": False,
            "scope_or_service_kind_used_as_feature": False,
            "threshold_selection_uses_labels": False,
            "forbidden_feature_columns_used": [],
        },
        "artifacts": {
            "scores_csv": file_info(SCORES_CSV),
            "pyg_gnn_v2_inference_summary": {"path": str(INFERENCE_SUMMARY_JSON), "exists": False, "size_bytes": 0},
            "threshold_sweep": file_info(THRESHOLD_SWEEP_JSON),
            "model": file_info(MODEL_PT),
            "training_config": file_info(TRAINING_CONFIG_JSON),
            "anomaly_threshold": file_info(ANOMALY_THRESHOLD_JSON),
        },
        "elapsedSeconds": elapsed,
        "validation": "PYG GNN V2 INFERENCE OK",
    }
    write_json(INFERENCE_SUMMARY_JSON, summary)
    summary["artifacts"]["pyg_gnn_v2_inference_summary"] = file_info(INFERENCE_SUMMARY_JSON)
    write_json(INFERENCE_SUMMARY_JSON, summary)
    return summary


def main() -> None:
    try:
        summary = run_inference()
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except Exception as exc:
        payload = {"status": "error", "step": "run_pyg_gnn_v2_inference", "message": str(exc)}
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
