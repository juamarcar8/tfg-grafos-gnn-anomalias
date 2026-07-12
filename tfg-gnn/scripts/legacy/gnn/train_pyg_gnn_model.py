from pathlib import Path
import json
import random
import sys

import numpy as np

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
PYG_DIR = ROOT / "data" / "gnn" / "fox_graph" / "pyg"
PYG_DATA_PT = PYG_DIR / "pyg_data.pt"
PYG_DATASET_SUMMARY_JSON = PYG_DIR / "pyg_dataset_summary.json"
PYG_FEATURE_CONFIG_JSON = PYG_DIR / "pyg_feature_config.json"

MODEL_DIR = ROOT / "models" / "fox_pyg_gnn_v1"
MODEL_PT = MODEL_DIR / "model.pt"
TRAINING_CONFIG_JSON = MODEL_DIR / "training_config.json"
TRAINING_METRICS_JSON = MODEL_DIR / "training_metrics.json"
ANOMALY_THRESHOLD_JSON = MODEL_DIR / "anomaly_threshold.json"
TRAINING_SUMMARY_JSON = MODEL_DIR / "training_summary.json"
NODE_FEATURE_SCALER_JSON = MODEL_DIR / "node_feature_scaler.json"
EDGE_FEATURE_SCALER_JSON = MODEL_DIR / "edge_feature_scaler.json"

BASELINE_MANIFEST = ROOT / "models" / "baselines" / "edge_autoencoder_baseline_v1" / "baseline_manifest.json"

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

CONFIG = {
    "model_name": "fox_pyg_gnn_v1",
    "model_type": "pyg_graphsage_edge_autoencoder",
    "public_model_type": "pyg_gnn_v1",
    "seed": 42,
    "device": "cpu",
    "epochs": 80,
    "learning_rate": 0.001,
    "weight_decay": 0.000001,
    "hidden_dim": 32,
    "embedding_dim": 16,
    "decoder_hidden_dim": 64,
    "dropout": 0.1,
    "threshold_percentile": 99.5,
    "loss": "mse_edge_attr_reconstruction",
    "encoder": "GraphSAGE",
    "conv_layer": "SAGEConv",
}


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
            "No se puede entrenar pyg_gnn_v1 porque falta PyTorch Geometric "
            f"o PyTorch: {TORCH_GEOMETRIC_IMPORT_ERROR}"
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


def set_seed(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.set_num_threads(1)
    torch.use_deterministic_algorithms(True)


def validate_inputs():
    missing = [
        str(path)
        for path in [PYG_DATA_PT, PYG_DATASET_SUMMARY_JSON, PYG_FEATURE_CONFIG_JSON]
        if not path.exists()
    ]
    if missing:
        raise FileNotFoundError(f"Faltan artefactos PyG: {missing}")

    dataset_summary = read_json(PYG_DATASET_SUMMARY_JSON)
    feature_config = read_json(PYG_FEATURE_CONFIG_JSON)

    if dataset_summary.get("validation") != "PYG DATASET OK":
        raise RuntimeError("pyg_dataset_summary.json no tiene validation PYG DATASET OK.")
    if dataset_summary.get("usesTorchGeometricData") is not True:
        raise RuntimeError("El summary PyG no confirma usesTorchGeometricData=true.")
    if dataset_summary.get("hasEdgeIndex") is not True:
        raise RuntimeError("El summary PyG no confirma hasEdgeIndex=true.")
    if dataset_summary.get("hasEdgeAttr") is not True:
        raise RuntimeError("El summary PyG no confirma hasEdgeAttr=true.")

    node_features = feature_config.get("node_feature_columns", [])
    edge_features = feature_config.get("edge_feature_columns", [])
    forbidden_used = sorted((set(node_features) | set(edge_features)) & set(FORBIDDEN_FEATURE_COLUMNS))
    forbidden_used.extend(feature_config.get("forbidden_feature_columns_used", []))
    forbidden_used = sorted(set(forbidden_used))
    if forbidden_used:
        raise RuntimeError(f"Features prohibidas usadas en dataset PyG: {forbidden_used}")

    return dataset_summary, feature_config


def build_model(data):
    return GraphSAGEEdgeAutoencoder(
        node_feature_dim=int(data.x.shape[1]),
        edge_feature_dim=int(data.train_edge_attr.shape[1]),
        hidden_dim=CONFIG["hidden_dim"],
        embedding_dim=CONFIG["embedding_dim"],
        decoder_hidden_dim=CONFIG["decoder_hidden_dim"],
        dropout=CONFIG["dropout"],
    )


def compute_errors(model, data, message_edge_index, score_edge_index, edge_attr):
    model.eval()
    with torch.no_grad():
        reconstruction = model(data.x, message_edge_index, score_edge_index)
        errors = torch.mean((reconstruction - edge_attr) ** 2, dim=1)
    return errors.cpu().numpy().astype(np.float64)


def train_model():
    ensure_pyg_available()
    dataset_summary, feature_config = validate_inputs()
    set_seed(CONFIG["seed"])

    data = torch_load(PYG_DATA_PT)
    message_edge_index = data.train_message_edge_index

    model = build_model(data)
    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=CONFIG["learning_rate"],
        weight_decay=CONFIG["weight_decay"],
    )
    criterion = nn.MSELoss()

    train_loss_history = []
    validation_loss_history = []

    for _epoch in range(CONFIG["epochs"]):
        model.train()
        optimizer.zero_grad()
        reconstruction = model(data.x, message_edge_index, data.train_score_edge_index)
        loss = criterion(reconstruction, data.train_edge_attr)
        loss.backward()
        optimizer.step()

        model.eval()
        with torch.no_grad():
            validation_reconstruction = model(data.x, message_edge_index, data.val_score_edge_index)
            validation_loss = criterion(validation_reconstruction, data.val_edge_attr)

        train_loss_history.append(float(loss.item()))
        validation_loss_history.append(float(validation_loss.item()))

    train_errors = compute_errors(
        model,
        data,
        message_edge_index,
        data.train_score_edge_index,
        data.train_edge_attr,
    )
    validation_errors = compute_errors(
        model,
        data,
        message_edge_index,
        data.val_score_edge_index,
        data.val_edge_attr,
    )
    clean_errors = np.concatenate([train_errors, validation_errors])
    threshold = float(np.percentile(clean_errors, CONFIG["threshold_percentile"]))

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    checkpoint = {
        "model_state_dict": model.state_dict(),
        "architecture": {
            "node_feature_dim": int(data.x.shape[1]),
            "edge_feature_dim": int(data.train_edge_attr.shape[1]),
            "hidden_dim": CONFIG["hidden_dim"],
            "embedding_dim": CONFIG["embedding_dim"],
            "decoder_hidden_dim": CONFIG["decoder_hidden_dim"],
            "dropout": CONFIG["dropout"],
            "encoder": CONFIG["encoder"],
            "conv_layer": CONFIG["conv_layer"],
        },
        "node_feature_columns": feature_config.get("node_feature_columns", []),
        "edge_feature_columns": feature_config.get("edge_feature_columns", []),
        "model_type": CONFIG["model_type"],
        "public_model_type": CONFIG["public_model_type"],
        "uses_pytorch_geometric": True,
        "uses_message_passing": True,
        "uses_edge_index": True,
    }
    torch.save(checkpoint, MODEL_PT)

    training_metrics = {
        "train_edges": int(data.train_edge_attr.shape[0]),
        "validation_edges": int(data.val_edge_attr.shape[0]),
        "train_loss_history": train_loss_history,
        "validation_loss_history": validation_loss_history,
        "final_train_loss": float(train_loss_history[-1]),
        "final_validation_loss": float(validation_loss_history[-1]),
        "min_validation_loss": float(np.min(validation_loss_history)),
        "epochs_ran": int(CONFIG["epochs"]),
        "reconstruction_error": {
            "train_mean": float(np.mean(train_errors)),
            "train_std": float(np.std(train_errors)),
            "validation_mean": float(np.mean(validation_errors)),
            "validation_std": float(np.std(validation_errors)),
            "clean_mean": float(np.mean(clean_errors)),
            "clean_std": float(np.std(clean_errors)),
            "clean_min": float(np.min(clean_errors)),
            "clean_median": float(np.percentile(clean_errors, 50)),
            "clean_p95": float(np.percentile(clean_errors, 95)),
            "clean_p99": float(np.percentile(clean_errors, 99)),
            "clean_p995": float(np.percentile(clean_errors, 99.5)),
            "clean_max": float(np.max(clean_errors)),
        },
    }

    threshold_payload = {
        "metric": "mse_edge_attr_reconstruction_error",
        "threshold": threshold,
        "percentile": float(CONFIG["threshold_percentile"]),
        "computed_on": "clean train + validation PyG edges",
        "training_edges": int(data.train_edge_attr.shape[0]),
        "validation_edges": int(data.val_edge_attr.shape[0]),
    }

    training_config = {
        **CONFIG,
        "uses_pytorch_geometric": True,
        "uses_message_passing": True,
        "uses_edge_index": True,
        "uses_torch_geometric_data": True,
        "architecture": checkpoint["architecture"],
        "node_features": feature_config.get("node_feature_columns", []),
        "edge_features": feature_config.get("edge_feature_columns", []),
        "forbidden_feature_columns": FORBIDDEN_FEATURE_COLUMNS,
        "forbidden_feature_columns_used": [],
        "baseline_comparison_target": "edge_autoencoder_baseline_v1",
        "pyg_data_path": str(PYG_DATA_PT),
        "pyg_dataset_summary_json": str(PYG_DATASET_SUMMARY_JSON),
    }

    write_json(TRAINING_CONFIG_JSON, training_config)
    write_json(TRAINING_METRICS_JSON, training_metrics)
    write_json(ANOMALY_THRESHOLD_JSON, threshold_payload)
    write_json(NODE_FEATURE_SCALER_JSON, feature_config.get("node_feature_scaler", {}))
    write_json(EDGE_FEATURE_SCALER_JSON, feature_config.get("edge_feature_scaler", {}))

    baseline_manifest = read_json(BASELINE_MANIFEST) if BASELINE_MANIFEST.exists() else None
    summary = {
        "status": "ok",
        "step": "train_pyg_gnn_model",
        "modelType": CONFIG["public_model_type"],
        "model_type": CONFIG["model_type"],
        "rows_used": int(data.train_edge_attr.shape[0] + data.val_edge_attr.shape[0]),
        "train_edges": int(data.train_edge_attr.shape[0]),
        "val_edges": int(data.val_edge_attr.shape[0]),
        "final_train_loss": training_metrics["final_train_loss"],
        "final_validation_loss": training_metrics["final_validation_loss"],
        "min_validation_loss": training_metrics["min_validation_loss"],
        "threshold": threshold_payload,
        "metrics": training_metrics,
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
        "baselineComparisonTarget": baseline_manifest,
        "artifacts": {
            "model": file_info(MODEL_PT),
            "training_config": file_info(TRAINING_CONFIG_JSON),
            "training_metrics": file_info(TRAINING_METRICS_JSON),
            "anomaly_threshold": file_info(ANOMALY_THRESHOLD_JSON),
            "node_feature_scaler": file_info(NODE_FEATURE_SCALER_JSON),
            "edge_feature_scaler": file_info(EDGE_FEATURE_SCALER_JSON),
            "training_summary": {
                "path": str(TRAINING_SUMMARY_JSON),
                "exists": False,
                "size_bytes": 0,
            },
        },
        "validation": "PYG GNN TRAINING OK",
    }
    write_json(TRAINING_SUMMARY_JSON, summary)
    summary["artifacts"]["training_summary"] = file_info(TRAINING_SUMMARY_JSON)
    write_json(TRAINING_SUMMARY_JSON, summary)
    return summary


def main():
    try:
        summary = train_model()
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except Exception as exc:
        payload = {
            "status": "error",
            "step": "train_pyg_gnn_model",
            "message": str(exc),
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
