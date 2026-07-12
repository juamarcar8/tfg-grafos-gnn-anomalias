from pathlib import Path
import json
import sys

import numpy as np
import pandas as pd

try:
    import torch
    from torch import nn
    import torch.nn.functional as F
    from torch_geometric.nn import SAGEConv
except ModuleNotFoundError as exc:
    torch = None
    nn = None
    F = None
    SAGEConv = None
    TORCH_GEOMETRIC_IMPORT_ERROR = exc
else:
    TORCH_GEOMETRIC_IMPORT_ERROR = None


ROOT = Path(__file__).resolve().parents[3]
GRAPH_DIR = ROOT / "data" / "gnn" / "fox_graph"
PYG_DIR = GRAPH_DIR / "pyg"
MODEL_DIR = ROOT / "models" / "fox_pyg_gnn_v1"

PYG_DATA_PT = PYG_DIR / "pyg_data.pt"
PYG_DATASET_SUMMARY_JSON = PYG_DIR / "pyg_dataset_summary.json"
INFERENCE_EDGES_CSV = GRAPH_DIR / "gnn_inference_edges.csv"

MODEL_PT = MODEL_DIR / "model.pt"
TRAINING_CONFIG_JSON = MODEL_DIR / "training_config.json"
ANOMALY_THRESHOLD_JSON = MODEL_DIR / "anomaly_threshold.json"

SCORES_CSV = GRAPH_DIR / "pyg_gnn_v1_anomaly_scores.csv"
INFERENCE_SUMMARY_JSON = GRAPH_DIR / "pyg_gnn_v1_inference_summary.json"

BATCH_SIZE = 16384

FORBIDDEN_FEATURE_COLUMNS = [
    "label",
    "labels",
    "Label",
    "Attack",
    "malicious",
    "maliciousFlows",
    "attacker",
    "attackerFlows",
    "role",
    "srcRole",
    "dstRole",
    "phase",
    "dominantAttackPhase",
    "scope",
    "assetScope",
    "serviceScope",
    "serviceKind",
    "isProtectedEnterpriseAsset",
    "isKnownScenarioAsset",
    "isCandidateEnterpriseService",
    "isScannedPortEndpoint",
    "dominantLabel",
    "evalIsMalicious",
    "evalIsAttackerRelated",
    "hasKnownMalicious",
]


if nn is not None:

    class GraphSAGEEdgeAutoencoder(nn.Module):
        def __init__(self, node_feature_dim, edge_feature_dim, hidden_dim, embedding_dim, decoder_hidden_dim, dropout):
            super().__init__()
            self.conv1 = SAGEConv(node_feature_dim, hidden_dim)
            self.conv2 = SAGEConv(hidden_dim, embedding_dim)
            self.dropout = float(dropout)
            decoder_input_dim = embedding_dim * 4
            self.decoder = nn.Sequential(
                nn.Linear(decoder_input_dim, decoder_hidden_dim),
                nn.ReLU(),
                nn.Linear(decoder_hidden_dim, decoder_hidden_dim),
                nn.ReLU(),
                nn.Linear(decoder_hidden_dim, edge_feature_dim),
            )

        def encode(self, x, edge_index):
            h = self.conv1(x, edge_index)
            h = F.relu(h)
            h = F.dropout(h, p=self.dropout, training=self.training)
            z = self.conv2(h, edge_index)
            return z

        def decode_edges(self, z, score_edge_index):
            src = score_edge_index[0]
            dst = score_edge_index[1]
            z_src = z[src]
            z_dst = z[dst]
            pair_features = torch.cat(
                [z_src, z_dst, torch.abs(z_src - z_dst), z_src * z_dst],
                dim=1,
            )
            return self.decoder(pair_features)

        def forward(self, x, edge_index, score_edge_index):
            z = self.encode(x, edge_index)
            return self.decode_edges(z, score_edge_index)

else:
    GraphSAGEEdgeAutoencoder = None


def ensure_pyg_available():
    if TORCH_GEOMETRIC_IMPORT_ERROR is not None:
        raise RuntimeError(
            "No se puede ejecutar inferencia pyg_gnn_v1 porque falta PyTorch "
            f"Geometric o PyTorch: {TORCH_GEOMETRIC_IMPORT_ERROR}"
        )


def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def file_info(path):
    return {
        "path": str(path),
        "exists": path.exists(),
        "size_bytes": path.stat().st_size if path.exists() else 0,
    }


def torch_load(path):
    try:
        return torch.load(path, map_location="cpu", weights_only=False)
    except TypeError:
        return torch.load(path, map_location="cpu")


def validate_required_files():
    missing = [
        str(path)
        for path in [
            PYG_DATA_PT,
            PYG_DATASET_SUMMARY_JSON,
            INFERENCE_EDGES_CSV,
            MODEL_PT,
            TRAINING_CONFIG_JSON,
            ANOMALY_THRESHOLD_JSON,
        ]
        if not path.exists()
    ]
    if missing:
        raise FileNotFoundError(f"Faltan artefactos requeridos para inferencia PyG: {missing}")


def load_model(training_config, checkpoint, data):
    architecture = checkpoint.get("architecture", {})
    model = GraphSAGEEdgeAutoencoder(
        node_feature_dim=int(architecture.get("node_feature_dim") or data.x.shape[1]),
        edge_feature_dim=int(architecture.get("edge_feature_dim") or data.inference_edge_attr.shape[1]),
        hidden_dim=int(architecture.get("hidden_dim") or training_config["hidden_dim"]),
        embedding_dim=int(architecture.get("embedding_dim") or training_config["embedding_dim"]),
        decoder_hidden_dim=int(architecture.get("decoder_hidden_dim") or training_config["decoder_hidden_dim"]),
        dropout=float(architecture.get("dropout") or training_config["dropout"]),
    )
    model.load_state_dict(checkpoint["model_state_dict"])
    model.eval()
    return model


def compute_reconstruction_errors(model, data):
    errors = []
    with torch.no_grad():
        z = model.encode(data.x, data.full_edge_index)
        edge_count = int(data.inference_score_edge_index.shape[1])
        for start in range(0, edge_count, BATCH_SIZE):
            end = min(start + BATCH_SIZE, edge_count)
            edge_index_batch = data.inference_score_edge_index[:, start:end]
            target = data.inference_edge_attr[start:end]
            reconstruction = model.decode_edges(z, edge_index_batch)
            batch_errors = torch.mean((reconstruction - target) ** 2, dim=1)
            errors.append(batch_errors.cpu().numpy())
    return np.concatenate(errors).astype(np.float64)


def parse_bool(value):
    if isinstance(value, bool):
        return value
    if value is None or pd.isna(value):
        return False
    return str(value).strip().lower() in {"true", "1", "yes", "y", "si", "sí"}


def error_stats(errors):
    return {
        "mean": float(np.mean(errors)),
        "std": float(np.std(errors)),
        "min": float(np.min(errors)),
        "median": float(np.percentile(errors, 50)),
        "p95": float(np.percentile(errors, 95)),
        "p99": float(np.percentile(errors, 99)),
        "p995": float(np.percentile(errors, 99.5)),
        "max": float(np.max(errors)),
    }


def average_precision_score(y_true, scores):
    y_true = np.asarray(y_true, dtype=bool)
    scores = np.asarray(scores, dtype=np.float64)
    positives = int(y_true.sum())
    if positives == 0:
        return None
    order = np.argsort(-scores)
    sorted_true = y_true[order]
    cumulative_tp = np.cumsum(sorted_true)
    ranks = np.arange(1, len(sorted_true) + 1)
    precision_at_k = cumulative_tp / ranks
    return float((precision_at_k * sorted_true).sum() / positives)


def build_eval_metrics(df):
    if "evalIsMalicious" not in df.columns:
        return {"available": False, "reason": "evalIsMalicious no existe."}

    y_true = df["evalIsMalicious"].apply(parse_bool).to_numpy(dtype=bool)
    y_pred = df["isAnomaly"].to_numpy(dtype=bool)
    scores = df["reconstructionError"].to_numpy(dtype=np.float64)

    tp = int(np.logical_and(y_pred, y_true).sum())
    fp = int(np.logical_and(y_pred, ~y_true).sum())
    tn = int(np.logical_and(~y_pred, ~y_true).sum())
    fn = int(np.logical_and(~y_pred, y_true).sum())
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    pr_auc = average_precision_score(y_true, scores)
    return {
        "available": True,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "prAuc": pr_auc,
    }


def top_counts(df, column, limit=10):
    if column not in df.columns or df.empty:
        return []
    counts = (
        df[column]
        .fillna("")
        .astype(str)
        .replace("", "unknown")
        .value_counts()
        .head(limit)
    )
    return [{column: str(index), "count": int(value)} for index, value in counts.items()]


def build_scores_dataframe(source_df, reconstruction_errors, threshold):
    scores_df = source_df.copy()
    scores_df["relationshipId"] = scores_df.get("edgeId", scores_df.index.astype(str))
    scores_df["reconstructionError"] = reconstruction_errors
    scores_df["anomalyThreshold"] = float(threshold)
    scores_df["anomalyScore"] = scores_df["reconstructionError"] / float(threshold)
    scores_df["isAnomaly"] = scores_df["reconstructionError"] >= float(threshold)
    scores_df["modelType"] = "pyg_gnn_v1"

    rename = {
        "dominantLabel": "label",
        "dominantAttackPhase": "phase",
    }
    for src, dst in rename.items():
        if src in scores_df.columns and dst not in scores_df.columns:
            scores_df[dst] = scores_df[src]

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
        "anomalyThreshold",
        "anomalyScore",
        "isAnomaly",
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


def run_inference():
    ensure_pyg_available()
    validate_required_files()

    dataset_summary = read_json(PYG_DATASET_SUMMARY_JSON)
    training_config = read_json(TRAINING_CONFIG_JSON)
    threshold_payload = read_json(ANOMALY_THRESHOLD_JSON)
    checkpoint = torch_load(MODEL_PT)
    data = torch_load(PYG_DATA_PT)
    source_df = pd.read_csv(INFERENCE_EDGES_CSV)

    if dataset_summary.get("validation") != "PYG DATASET OK":
        raise RuntimeError("pyg_dataset_summary.json no tiene validation PYG DATASET OK.")
    if training_config.get("uses_message_passing") is not True:
        raise RuntimeError("training_config no confirma uses_message_passing=true.")
    if int(data.inference_score_edge_index.shape[1]) != int(len(source_df)):
        raise RuntimeError("El número de aristas PyG de inferencia no coincide con gnn_inference_edges.csv.")

    forbidden_used = training_config.get("forbidden_feature_columns_used", [])
    if forbidden_used:
        raise RuntimeError(f"training_config contiene features prohibidas usadas: {forbidden_used}")

    threshold = float(threshold_payload.get("threshold", 0))
    if not np.isfinite(threshold) or threshold <= 0:
        raise RuntimeError(f"Threshold PyG inválido: {threshold}")

    model = load_model(training_config, checkpoint, data)
    reconstruction_errors = compute_reconstruction_errors(model, data)
    scores_df = build_scores_dataframe(source_df, reconstruction_errors, threshold)
    SCORES_CSV.parent.mkdir(parents=True, exist_ok=True)
    scores_df.to_csv(SCORES_CSV, index=False)

    anomaly_df = scores_df[scores_df["isAnomaly"]]
    total_rows = int(len(scores_df))
    anomaly_rows = int(len(anomaly_df))
    anomaly_rate = anomaly_rows / total_rows if total_rows else 0.0
    eval_metrics = build_eval_metrics(scores_df)

    summary = {
        "status": "ok",
        "step": "run_pyg_gnn_inference",
        "modelType": "pyg_gnn_v1",
        "model_type": "pyg_graphsage_edge_autoencoder",
        "input_csv": str(INFERENCE_EDGES_CSV),
        "rowsScored": total_rows,
        "totalRows": total_rows,
        "anomalyRows": anomaly_rows,
        "anomalyRate": float(anomaly_rate),
        "threshold": float(threshold),
        "precision": eval_metrics.get("precision"),
        "recall": eval_metrics.get("recall"),
        "f1": eval_metrics.get("f1"),
        "prAuc": eval_metrics.get("prAuc"),
        "metrics": {
            "reconstruction_error": error_stats(reconstruction_errors),
            "evaluation": eval_metrics,
        },
        "topAnomalyLabels": top_counts(anomaly_df, "label"),
        "topAnomalyAttackPhases": top_counts(anomaly_df, "phase"),
        "usesPytorchGeometric": True,
        "usesMessagePassing": True,
        "usesEdgeIndex": True,
        "usesTorchGeometricData": True,
        "forbiddenFeatureColumnsUsed": [],
        "quality": {
            "labels_used_as_features": False,
            "attacker_role_used_as_feature": False,
            "scope_or_service_kind_used_as_feature": False,
            "forbidden_feature_columns": FORBIDDEN_FEATURE_COLUMNS,
            "forbidden_feature_columns_used": [],
        },
        "artifacts": {
            "pyg_gnn_v1_anomaly_scores": file_info(SCORES_CSV),
            "pyg_gnn_v1_inference_summary": {
                "path": str(INFERENCE_SUMMARY_JSON),
                "exists": False,
                "size_bytes": 0,
            },
            "model": file_info(MODEL_PT),
            "training_config": file_info(TRAINING_CONFIG_JSON),
            "anomaly_threshold": file_info(ANOMALY_THRESHOLD_JSON),
            "pyg_data": file_info(PYG_DATA_PT),
        },
        "validation": "PYG GNN INFERENCE OK",
    }

    write_json(INFERENCE_SUMMARY_JSON, summary)
    summary["artifacts"]["pyg_gnn_v1_inference_summary"] = file_info(INFERENCE_SUMMARY_JSON)
    write_json(INFERENCE_SUMMARY_JSON, summary)
    return summary


def main():
    try:
        summary = run_inference()
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except Exception as exc:
        payload = {
            "status": "error",
            "step": "run_pyg_gnn_inference",
            "message": str(exc),
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
