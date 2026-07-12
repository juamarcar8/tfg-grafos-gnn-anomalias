from __future__ import annotations

import json
import math
import random
import sys
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    from torch_geometric.nn import GATv2Conv, GINEConv, SAGEConv, TransformerConv
except Exception as exc:  # pragma: no cover - handled at runtime
    GINEConv = None
    TransformerConv = None
    GATv2Conv = None
    SAGEConv = None
    PYG_NN_IMPORT_ERROR = exc
else:
    PYG_NN_IMPORT_ERROR = None

from scripts.legacy.gnn.prepare_pyg_dataset_from_csv import FORBIDDEN_FEATURE_COLUMNS, ROOT, file_info, write_json
from scripts.legacy.gnn.prepare_pyg_v2_dataset_from_csv import (
    EDGE_FEATURE_COLUMNS,
    NODE_FEATURE_COLUMNS_V2,
    PYG_V2_DATA_PT,
    PYG_V2_DATASET_SUMMARY_JSON,
    PYG_V2_FEATURE_CONFIG_JSON,
)


MODEL_DIR = ROOT / "models" / "fox_pyg_gnn_v2"
MODEL_PT = MODEL_DIR / "model.pt"
TRAINING_CONFIG_JSON = MODEL_DIR / "training_config.json"
TRAINING_METRICS_JSON = MODEL_DIR / "training_metrics.json"
ANOMALY_THRESHOLD_JSON = MODEL_DIR / "anomaly_threshold.json"
TRAINING_SUMMARY_JSON = MODEL_DIR / "training_summary.json"
FEATURE_CONFIG_JSON = MODEL_DIR / "feature_config.json"

SEED = 42
CONFIG = {
    "model_name": "fox_pyg_gnn_v2",
    "modelType": "pyg_gnn_v2",
    "model_type": "pyg_gnn_v2",
    "architecture": "edge_aware_graph_autoencoder_v2",
    "preferred_conv_type": "GINEConv",
    "hidden_dim": 64,
    "embedding_dim": 32,
    "num_layers": 2,
    "dropout": 0.15,
    "learning_rate": 0.001,
    "epochs": 80,
    "patience": 12,
    "threshold_percentile": 99.0,
    "threshold_percentiles": [95.0, 97.5, 99.0, 99.5],
    "loss": "smooth_l1",
    "decoder_hidden_dim": 96,
    "message_graph_source": "clean_train_edges_only",
    "compared_against": ["edge_autoencoder_baseline_v1", "pyg_gnn_v1"],
}


def read_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def torch_load(path: Path):
    try:
        return torch.load(path, map_location="cpu", weights_only=False)
    except TypeError:
        return torch.load(path, map_location="cpu")


def ensure_required_files() -> None:
    missing = [str(path) for path in [PYG_V2_DATA_PT, PYG_V2_DATASET_SUMMARY_JSON, PYG_V2_FEATURE_CONFIG_JSON] if not path.exists()]
    if missing:
        raise FileNotFoundError(f"Faltan artefactos PyG v2. Ejecute /gnn/prepare-dataset con include_pyg_v2=true. Missing={missing}")
    if PYG_NN_IMPORT_ERROR is not None:
        raise RuntimeError(f"No se pudieron importar capas PyG: {PYG_NN_IMPORT_ERROR!r}")


def select_conv_type() -> tuple[str, bool]:
    if GINEConv is not None:
        return "GINEConv", True
    if TransformerConv is not None:
        return "TransformerConv", True
    if GATv2Conv is not None:
        return "GATv2Conv", True
    if SAGEConv is not None:
        return "EdgeAwareSAGEFallback", False
    raise RuntimeError("No hay capa PyG disponible para pyg_gnn_v2.")


class EdgeAwareGraphAutoencoderV2(nn.Module):
    def __init__(
        self,
        node_feature_dim: int,
        edge_feature_dim: int,
        hidden_dim: int,
        embedding_dim: int,
        decoder_hidden_dim: int,
        dropout: float,
        conv_type: str,
    ):
        super().__init__()
        self.conv_type = conv_type
        self.uses_edge_attr_in_message_passing = conv_type in {"GINEConv", "TransformerConv", "GATv2Conv"}
        self.node_encoder = nn.Linear(node_feature_dim, hidden_dim)
        self.input_norm = nn.LayerNorm(hidden_dim)
        self.dropout = nn.Dropout(dropout)

        if conv_type == "GINEConv":
            self.conv1 = GINEConv(
                nn=nn.Sequential(nn.Linear(hidden_dim, hidden_dim), nn.ReLU(), nn.Linear(hidden_dim, hidden_dim)),
                edge_dim=edge_feature_dim,
            )
            self.conv2 = GINEConv(
                nn=nn.Sequential(nn.Linear(hidden_dim, embedding_dim), nn.ReLU(), nn.Linear(embedding_dim, embedding_dim)),
                edge_dim=edge_feature_dim,
            )
        elif conv_type == "TransformerConv":
            self.conv1 = TransformerConv(hidden_dim, hidden_dim, heads=1, concat=False, edge_dim=edge_feature_dim)
            self.conv2 = TransformerConv(hidden_dim, embedding_dim, heads=1, concat=False, edge_dim=edge_feature_dim)
        elif conv_type == "GATv2Conv":
            self.conv1 = GATv2Conv(hidden_dim, hidden_dim, heads=1, concat=False, edge_dim=edge_feature_dim)
            self.conv2 = GATv2Conv(hidden_dim, embedding_dim, heads=1, concat=False, edge_dim=edge_feature_dim)
        elif conv_type == "EdgeAwareSAGEFallback":
            self.conv1 = SAGEConv(hidden_dim, hidden_dim)
            self.conv2 = SAGEConv(hidden_dim, embedding_dim)
        else:
            raise ValueError(f"conv_type no soportado: {conv_type}")

        self.norm1 = nn.LayerNorm(hidden_dim)
        self.norm2 = nn.LayerNorm(embedding_dim)
        self.residual2 = nn.Linear(hidden_dim, embedding_dim) if hidden_dim != embedding_dim else nn.Identity()
        decoder_input_dim = embedding_dim * 4
        self.decoder = nn.Sequential(
            nn.Linear(decoder_input_dim, decoder_hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(decoder_hidden_dim, decoder_hidden_dim),
            nn.ReLU(),
            nn.Linear(decoder_hidden_dim, edge_feature_dim),
        )

    def _conv(self, conv, x, edge_index, edge_attr):
        if self.conv_type == "EdgeAwareSAGEFallback":
            return conv(x, edge_index)
        return conv(x, edge_index, edge_attr)

    def encode(self, x, edge_index, edge_attr):
        h = self.input_norm(self.node_encoder(x))
        h1 = self._conv(self.conv1, h, edge_index, edge_attr)
        h1 = self.norm1(F.relu(h1 + h))
        h1 = self.dropout(h1)
        h2 = self._conv(self.conv2, h1, edge_index, edge_attr)
        z = self.norm2(F.relu(h2 + self.residual2(h1)))
        return z

    def decode_edges(self, z, score_edge_index):
        src = score_edge_index[0]
        dst = score_edge_index[1]
        z_src = z[src]
        z_dst = z[dst]
        pair_features = torch.cat([z_src, z_dst, torch.abs(z_src - z_dst), z_src * z_dst], dim=1)
        return self.decoder(pair_features)

    def forward(self, x, edge_index, edge_attr, score_edge_index):
        z = self.encode(x, edge_index, edge_attr)
        return self.decode_edges(z, score_edge_index)


def set_seed() -> None:
    random.seed(SEED)
    np.random.seed(SEED)
    torch.manual_seed(SEED)


def criterion_from_config():
    if CONFIG["loss"] == "smooth_l1":
        return nn.SmoothL1Loss()
    if CONFIG["loss"] == "mse":
        return nn.MSELoss()
    raise ValueError(f"loss no soportada: {CONFIG['loss']}")


def reconstruction_errors(model: EdgeAwareGraphAutoencoderV2, data, score_edge_index, target_edge_attr) -> np.ndarray:
    model.eval()
    with torch.no_grad():
        z = model.encode(data.x, data.edge_index, data.edge_attr)
        reconstruction = model.decode_edges(z, score_edge_index)
        errors = torch.mean((reconstruction - target_edge_attr) ** 2, dim=1)
    return errors.detach().cpu().numpy().astype(np.float64)


def validate_features(feature_config: dict) -> list[str]:
    node_features = feature_config.get("node_feature_columns", NODE_FEATURE_COLUMNS_V2)
    edge_features = feature_config.get("edge_feature_columns", EDGE_FEATURE_COLUMNS)
    forbidden_used = sorted((set(node_features) | set(edge_features)) & set(FORBIDDEN_FEATURE_COLUMNS))
    forbidden_used.extend(feature_config.get("forbidden_feature_columns_used", []))
    forbidden_used = sorted(set(forbidden_used))
    if forbidden_used:
        raise RuntimeError(f"Features prohibidas usadas en PyG v2: {forbidden_used}")
    return forbidden_used


def train_model() -> dict:
    start = time.time()
    ensure_required_files()
    set_seed()
    data = torch_load(PYG_V2_DATA_PT)
    dataset_summary = read_json(PYG_V2_DATASET_SUMMARY_JSON)
    feature_config = read_json(PYG_V2_FEATURE_CONFIG_JSON)
    forbidden_used = validate_features(feature_config)
    conv_type, uses_edge_attr_in_message_passing = select_conv_type()

    model = EdgeAwareGraphAutoencoderV2(
        node_feature_dim=int(data.x.shape[1]),
        edge_feature_dim=int(data.train_score_edge_attr.shape[1]),
        hidden_dim=CONFIG["hidden_dim"],
        embedding_dim=CONFIG["embedding_dim"],
        decoder_hidden_dim=CONFIG["decoder_hidden_dim"],
        dropout=CONFIG["dropout"],
        conv_type=conv_type,
    )
    optimizer = torch.optim.Adam(model.parameters(), lr=CONFIG["learning_rate"], weight_decay=1e-5)
    criterion = criterion_from_config()

    train_losses: list[float] = []
    val_losses: list[float] = []
    best_state = None
    best_val = math.inf
    best_epoch = 0
    patience_left = CONFIG["patience"]

    for epoch in range(1, CONFIG["epochs"] + 1):
        model.train()
        optimizer.zero_grad()
        reconstruction = model(data.x, data.edge_index, data.edge_attr, data.train_score_edge_index)
        loss = criterion(reconstruction, data.train_score_edge_attr)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
        optimizer.step()

        model.eval()
        with torch.no_grad():
            val_reconstruction = model(data.x, data.edge_index, data.edge_attr, data.val_score_edge_index)
            val_loss = criterion(val_reconstruction, data.val_score_edge_attr)

        train_loss = float(loss.item())
        validation_loss = float(val_loss.item())
        train_losses.append(train_loss)
        val_losses.append(validation_loss)

        if validation_loss < best_val - 1e-7:
            best_val = validation_loss
            best_epoch = epoch
            best_state = {key: value.detach().cpu().clone() for key, value in model.state_dict().items()}
            patience_left = CONFIG["patience"]
        else:
            patience_left -= 1
            if patience_left <= 0:
                break

    if best_state is not None:
        model.load_state_dict(best_state)

    train_errors = reconstruction_errors(model, data, data.train_score_edge_index, data.train_score_edge_attr)
    val_errors = reconstruction_errors(model, data, data.val_score_edge_index, data.val_score_edge_attr)
    clean_errors = np.concatenate([train_errors, val_errors])
    thresholds_by_percentile = {
        str(percentile): float(np.percentile(clean_errors, percentile))
        for percentile in CONFIG["threshold_percentiles"]
    }
    threshold = thresholds_by_percentile[str(CONFIG["threshold_percentile"])]

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    checkpoint = {
        "model_state_dict": model.state_dict(),
        "config": CONFIG,
        "conv_type": conv_type,
        "node_features": feature_config.get("node_feature_columns", NODE_FEATURE_COLUMNS_V2),
        "edge_features": feature_config.get("edge_feature_columns", EDGE_FEATURE_COLUMNS),
        "uses_edge_attr_in_message_passing": uses_edge_attr_in_message_passing,
    }
    torch.save(checkpoint, MODEL_PT)

    training_config = {
        **CONFIG,
        "conv_type": conv_type,
        "uses_pytorch_geometric": True,
        "uses_message_passing": True,
        "uses_edge_index": True,
        "uses_edge_attr_in_message_passing": uses_edge_attr_in_message_passing,
        "message_graph_source": "clean_train_edges_only",
        "node_features": feature_config.get("node_feature_columns", NODE_FEATURE_COLUMNS_V2),
        "edge_features": feature_config.get("edge_feature_columns", EDGE_FEATURE_COLUMNS),
        "forbidden_feature_columns_used": forbidden_used,
        "compared_against": CONFIG["compared_against"],
    }
    write_json(TRAINING_CONFIG_JSON, training_config)

    metrics = {
        "train_edges": int(data.train_score_edge_index.shape[1]),
        "validation_edges": int(data.val_score_edge_index.shape[1]),
        "message_edges": int(data.edge_index.shape[1]),
        "train_loss_history": train_losses,
        "validation_loss_history": val_losses,
        "final_train_loss": train_losses[-1] if train_losses else None,
        "final_validation_loss": val_losses[-1] if val_losses else None,
        "min_validation_loss": float(best_val),
        "best_epoch": int(best_epoch),
        "epochs_ran": int(len(train_losses)),
        "train_reconstruction_error": {
            "mean": float(np.mean(train_errors)),
            "std": float(np.std(train_errors)),
            "median": float(np.median(train_errors)),
            "p99": float(np.percentile(train_errors, 99.0)),
            "max": float(np.max(train_errors)),
        },
        "validation_reconstruction_error": {
            "mean": float(np.mean(val_errors)),
            "std": float(np.std(val_errors)),
            "median": float(np.median(val_errors)),
            "p99": float(np.percentile(val_errors, 99.0)),
            "max": float(np.max(val_errors)),
        },
    }
    write_json(TRAINING_METRICS_JSON, metrics)

    threshold_payload = {
        "metric": "mse_edge_attr_reconstruction_error",
        "threshold": threshold,
        "percentile": float(CONFIG["threshold_percentile"]),
        "thresholdPercentile": float(CONFIG["threshold_percentile"]),
        "thresholds_by_percentile": thresholds_by_percentile,
        "computed_on": "clean train + validation PyG v2 edges",
        "training_edges": int(data.train_score_edge_index.shape[1]),
        "validation_edges": int(data.val_score_edge_index.shape[1]),
        "selection_uses_labels": False,
    }
    write_json(ANOMALY_THRESHOLD_JSON, threshold_payload)
    write_json(FEATURE_CONFIG_JSON, feature_config)

    elapsed = round(time.time() - start, 3)
    summary = {
        "status": "ok",
        "step": "train_pyg_gnn_v2_model",
        "modelType": "pyg_gnn_v2",
        "model_type": "pyg_gnn_v2",
        "architecture": CONFIG["architecture"],
        "convType": conv_type,
        "rows_used": int(data.train_score_edge_index.shape[1] + data.val_score_edge_index.shape[1]),
        "train_edges": int(data.train_score_edge_index.shape[1]),
        "val_edges": int(data.val_score_edge_index.shape[1]),
        "messageEdges": int(data.edge_index.shape[1]),
        "final_train_loss": metrics["final_train_loss"],
        "final_validation_loss": metrics["final_validation_loss"],
        "min_validation_loss": metrics["min_validation_loss"],
        "best_epoch": int(best_epoch),
        "threshold": threshold_payload,
        "thresholdPercentile": float(CONFIG["threshold_percentile"]),
        "thresholds_by_percentile": thresholds_by_percentile,
        "usesPytorchGeometric": True,
        "usesTorchGeometricData": True,
        "usesMessagePassing": True,
        "usesEdgeIndex": True,
        "usesEdgeAttrInMessagePassing": uses_edge_attr_in_message_passing,
        "usesCleanTrainMessageGraph": True,
        "messageGraphSource": "clean_train_edges_only",
        "forbiddenFeatureColumnsUsed": forbidden_used,
        "quality": {
            "labels_used_as_features": False,
            "attacker_role_used_as_feature": False,
            "scope_or_service_kind_used_as_feature": False,
            "uses_inference_edges_for_training": False,
            "threshold_selection_uses_labels": False,
            "forbidden_feature_columns_used": forbidden_used,
        },
        "datasetSummary": dataset_summary,
        "artifacts": {
            "model": file_info(MODEL_PT),
            "training_config": file_info(TRAINING_CONFIG_JSON),
            "training_metrics": file_info(TRAINING_METRICS_JSON),
            "anomaly_threshold": file_info(ANOMALY_THRESHOLD_JSON),
            "feature_config": file_info(FEATURE_CONFIG_JSON),
            "training_summary": {"path": str(TRAINING_SUMMARY_JSON), "exists": False, "size_bytes": 0},
        },
        "elapsedSeconds": elapsed,
        "validation": "PYG GNN V2 TRAINING OK",
    }
    write_json(TRAINING_SUMMARY_JSON, summary)
    summary["artifacts"]["training_summary"] = file_info(TRAINING_SUMMARY_JSON)
    write_json(TRAINING_SUMMARY_JSON, summary)
    return summary


def main() -> None:
    try:
        summary = train_model()
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except Exception as exc:
        payload = {"status": "error", "step": "train_pyg_gnn_v2_model", "message": str(exc)}
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
