from pathlib import Path
import json
import random
import sys

import numpy as np
import pandas as pd

try:
    import torch
    from torch import nn
    from torch.utils.data import DataLoader, TensorDataset
except ModuleNotFoundError as exc:
    torch = None
    nn = None
    DataLoader = None
    TensorDataset = None
    TORCH_IMPORT_ERROR = exc
else:
    TORCH_IMPORT_ERROR = None


ROOT = Path(__file__).resolve().parents[3]
DATASET_DIR = ROOT / "data" / "gnn" / "fox_graph"
TRAIN_EDGES_CSV = DATASET_DIR / "gnn_train_edges.csv"
DATASET_SUMMARY_JSON = DATASET_DIR / "gnn_dataset_summary.json"

MODEL_DIR = ROOT / "models" / "baselines" / "edge_autoencoder_baseline_v1"
MODEL_PT = MODEL_DIR / "model.pt"
FEATURE_SCALER_JSON = MODEL_DIR / "feature_scaler.json"
TRAINING_CONFIG_JSON = MODEL_DIR / "training_config.json"
TRAINING_METRICS_JSON = MODEL_DIR / "training_metrics.json"
ANOMALY_THRESHOLD_JSON = MODEL_DIR / "anomaly_threshold.json"
TRAINING_SUMMARY_JSON = MODEL_DIR / "training_summary.json"

MODEL_FEATURE_COLUMNS = [
    "flows",
    "totalBytes",
    "totalPackets",
    "avgBytesPerFlow",
    "avgPacketsPerFlow",
    "dstPort",
    "protoCode",
    "logFlows",
    "logBytes",
    "logPackets",
]

FORBIDDEN_FEATURE_COLUMNS = [
    "dominantLabel",
    "dominantAttackPhase",
    "evalIsMalicious",
    "evalIsAttackerRelated",
    "maliciousFlows",
    "attackerFlows",
    "hasKnownMalicious",
    "srcRole",
    "dstRole",
]

CONFIG = {
    "model_name": "fox_edge_autoencoder_v1",
    "model_type": "edge_autoencoder",
    "seed": 42,
    "device": "cpu",
    "validation_fraction": 0.2,
    "batch_size": 256,
    "epochs": 80,
    "learning_rate": 0.001,
    "weight_decay": 0.000001,
    "hidden_dims": [32, 16, 8],
    "activation": "relu",
    "loss": "mse_reconstruction",
    "threshold_percentile": 99.5,
    "normalization": "standard_score",
}


if nn is not None:

    class EdgeAutoencoder(nn.Module):
        def __init__(self, input_dim, hidden_dims):
            super().__init__()
            h1, h2, latent = hidden_dims

            self.encoder = nn.Sequential(
                nn.Linear(input_dim, h1),
                nn.ReLU(),
                nn.Linear(h1, h2),
                nn.ReLU(),
                nn.Linear(h2, latent),
                nn.ReLU(),
            )
            self.decoder = nn.Sequential(
                nn.Linear(latent, h2),
                nn.ReLU(),
                nn.Linear(h2, h1),
                nn.ReLU(),
                nn.Linear(h1, input_dim),
            )

        def forward(self, x):
            return self.decoder(self.encoder(x))

else:
    EdgeAutoencoder = None


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def file_info(path):
    return {
        "path": str(path),
        "exists": path.exists(),
        "size_bytes": path.stat().st_size if path.exists() else 0,
    }


def ensure_torch_available():
    if TORCH_IMPORT_ERROR is not None:
        raise RuntimeError(
            "Falta la dependencia PyTorch. Instala el paquete 'torch' en el "
            "entorno del contenedor TFG-gnn para ejecutar el entrenamiento."
        )


def set_reproducible_seed(seed):
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.set_num_threads(1)
    torch.use_deterministic_algorithms(True)


def validate_inputs():
    if not TRAIN_EDGES_CSV.exists():
        raise FileNotFoundError(f"No existe el CSV de entrenamiento: {TRAIN_EDGES_CSV}")

    if not DATASET_SUMMARY_JSON.exists():
        raise FileNotFoundError(f"No existe el summary del dataset GNN: {DATASET_SUMMARY_JSON}")

    summary = read_json(DATASET_SUMMARY_JSON)

    if summary.get("status") != "ok":
        raise RuntimeError(f"gnn_dataset_summary.json no tiene status ok: {summary.get('status')}")

    quality = summary.get("quality", {})
    summary_features = quality.get("model_feature_columns")

    if summary_features is not None and summary_features != MODEL_FEATURE_COLUMNS:
        raise RuntimeError(
            "Las features declaradas en gnn_dataset_summary.json no coinciden "
            "con las features permitidas para el entrenamiento."
        )

    if quality.get("labels_used_as_features") is not False:
        raise RuntimeError("El summary indica que hay labels usados como features.")

    if quality.get("attacker_role_used_as_feature") is not False:
        raise RuntimeError("El summary indica que hay roles attacker usados como features.")

    if quality.get("malicious_edges_in_train") != 0:
        raise RuntimeError("El summary indica malicious_edges_in_train distinto de 0.")

    if quality.get("attacker_edges_in_train") != 0:
        raise RuntimeError("El summary indica attacker_edges_in_train distinto de 0.")

    forbidden_declared = sorted(set(MODEL_FEATURE_COLUMNS) & set(FORBIDDEN_FEATURE_COLUMNS))
    if forbidden_declared:
        raise RuntimeError(f"Features prohibidas declaradas para el modelo: {forbidden_declared}")

    return summary


def load_feature_matrix(dataset_summary):
    df = pd.read_csv(TRAIN_EDGES_CSV)

    expected_train_edges = dataset_summary.get("edges", {}).get("train")
    if expected_train_edges is not None and int(expected_train_edges) != int(len(df)):
        raise RuntimeError(
            f"El numero de filas de gnn_train_edges.csv no coincide con el summary. "
            f"summary={expected_train_edges}, csv={len(df)}"
        )

    missing_features = [col for col in MODEL_FEATURE_COLUMNS if col not in df.columns]
    if missing_features:
        raise RuntimeError(f"Faltan features requeridas en gnn_train_edges.csv: {missing_features}")

    forbidden_in_input = [col for col in FORBIDDEN_FEATURE_COLUMNS if col in df.columns]

    feature_df = df[MODEL_FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce")
    feature_array = feature_df.to_numpy(dtype=np.float32)

    if not np.isfinite(feature_array).all():
        bad_columns = []
        finite_mask = np.isfinite(feature_array)
        for idx, column in enumerate(MODEL_FEATURE_COLUMNS):
            if not finite_mask[:, idx].all():
                bad_columns.append(column)
        raise RuntimeError(f"Hay valores NaN o infinitos en features numericas: {bad_columns}")

    if len(feature_array) == 0:
        raise RuntimeError("gnn_train_edges.csv no contiene filas de entrenamiento.")

    return df, feature_array, forbidden_in_input


def fit_standard_scaler(feature_array):
    mean = feature_array.mean(axis=0)
    std = feature_array.std(axis=0)
    zero_std_columns = [
        MODEL_FEATURE_COLUMNS[idx]
        for idx, value in enumerate(std)
        if float(value) == 0.0
    ]
    safe_std = std.copy()
    safe_std[safe_std == 0.0] = 1.0
    scaled = (feature_array - mean) / safe_std

    if not np.isfinite(scaled).all():
        raise RuntimeError("La matriz normalizada contiene valores NaN o infinitos.")

    scaler = {
        "method": "standard_score",
        "fit_on": str(TRAIN_EDGES_CSV),
        "fitted_rows": int(feature_array.shape[0]),
        "feature_columns": MODEL_FEATURE_COLUMNS,
        "mean": {
            column: float(mean[idx])
            for idx, column in enumerate(MODEL_FEATURE_COLUMNS)
        },
        "std": {
            column: float(safe_std[idx])
            for idx, column in enumerate(MODEL_FEATURE_COLUMNS)
        },
        "zero_std_columns": zero_std_columns,
    }

    return scaled.astype(np.float32), scaler


def split_indices(row_count, validation_fraction, seed):
    rng = np.random.default_rng(seed)
    indices = np.arange(row_count)
    rng.shuffle(indices)

    validation_size = max(1, int(row_count * validation_fraction))
    validation_indices = indices[:validation_size]
    train_indices = indices[validation_size:]

    if len(train_indices) == 0:
        raise RuntimeError("No quedan filas para entrenamiento tras el split de validacion.")

    return train_indices, validation_indices


def train_autoencoder(scaled_features):
    set_reproducible_seed(CONFIG["seed"])

    train_indices, validation_indices = split_indices(
        row_count=scaled_features.shape[0],
        validation_fraction=CONFIG["validation_fraction"],
        seed=CONFIG["seed"],
    )

    train_tensor = torch.tensor(scaled_features[train_indices], dtype=torch.float32)
    validation_tensor = torch.tensor(scaled_features[validation_indices], dtype=torch.float32)

    train_dataset = TensorDataset(train_tensor)
    generator = torch.Generator().manual_seed(CONFIG["seed"])
    train_loader = DataLoader(
        train_dataset,
        batch_size=CONFIG["batch_size"],
        shuffle=True,
        generator=generator,
        num_workers=0,
    )

    model = EdgeAutoencoder(
        input_dim=len(MODEL_FEATURE_COLUMNS),
        hidden_dims=CONFIG["hidden_dims"],
    )
    criterion = nn.MSELoss()
    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=CONFIG["learning_rate"],
        weight_decay=CONFIG["weight_decay"],
    )

    train_loss_history = []
    validation_loss_history = []

    for _epoch in range(CONFIG["epochs"]):
        model.train()
        batch_losses = []

        for (batch,) in train_loader:
            optimizer.zero_grad()
            reconstruction = model(batch)
            loss = criterion(reconstruction, batch)
            loss.backward()
            optimizer.step()
            batch_losses.append(float(loss.item()))

        model.eval()
        with torch.no_grad():
            validation_reconstruction = model(validation_tensor)
            validation_loss = criterion(validation_reconstruction, validation_tensor)

        train_loss_history.append(float(np.mean(batch_losses)))
        validation_loss_history.append(float(validation_loss.item()))

    return model, {
        "train_rows": int(len(train_indices)),
        "validation_rows": int(len(validation_indices)),
        "train_loss_history": train_loss_history,
        "validation_loss_history": validation_loss_history,
        "final_train_loss": float(train_loss_history[-1]),
        "final_validation_loss": float(validation_loss_history[-1]),
        "min_validation_loss": float(np.min(validation_loss_history)),
        "epochs_ran": int(CONFIG["epochs"]),
    }


def compute_reconstruction_errors(model, scaled_features):
    full_tensor = torch.tensor(scaled_features, dtype=torch.float32)

    model.eval()
    with torch.no_grad():
        reconstruction = model(full_tensor)
        errors = torch.mean((reconstruction - full_tensor) ** 2, dim=1).cpu().numpy()

    return errors.astype(np.float64)


def build_error_metrics(errors):
    threshold = float(np.percentile(errors, CONFIG["threshold_percentile"]))

    return threshold, {
        "reconstruction_error": {
            "mean": float(np.mean(errors)),
            "std": float(np.std(errors)),
            "min": float(np.min(errors)),
            "median": float(np.percentile(errors, 50)),
            "p95": float(np.percentile(errors, 95)),
            "p99": float(np.percentile(errors, 99)),
            "p995": float(np.percentile(errors, 99.5)),
            "max": float(np.max(errors)),
        }
    }


def save_model(model):
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "architecture": {
                "input_dim": len(MODEL_FEATURE_COLUMNS),
                "hidden_dims": CONFIG["hidden_dims"],
                "activation": CONFIG["activation"],
            },
            "feature_columns": MODEL_FEATURE_COLUMNS,
            "model_type": CONFIG["model_type"],
        },
        MODEL_PT,
    )


def train_model():
    ensure_torch_available()
    dataset_summary = validate_inputs()
    _edges_df, feature_array, forbidden_in_input = load_feature_matrix(dataset_summary)
    scaled_features, scaler = fit_standard_scaler(feature_array)

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    model, training_metrics = train_autoencoder(scaled_features)
    reconstruction_errors = compute_reconstruction_errors(model, scaled_features)
    threshold, error_metrics = build_error_metrics(reconstruction_errors)

    full_config = {
        **CONFIG,
        "input_csv": str(TRAIN_EDGES_CSV),
        "dataset_summary_json": str(DATASET_SUMMARY_JSON),
        "output_dir": str(MODEL_DIR),
        "feature_columns": MODEL_FEATURE_COLUMNS,
        "forbidden_feature_columns": FORBIDDEN_FEATURE_COLUMNS,
        "uses_inference_edges_for_training": False,
        "labels_used_as_features": False,
        "attacker_role_used_as_feature": False,
    }

    metrics = {
        **training_metrics,
        **error_metrics,
    }

    threshold_payload = {
        "metric": "mse_reconstruction_error",
        "threshold": threshold,
        "percentile": float(CONFIG["threshold_percentile"]),
        "computed_on": str(TRAIN_EDGES_CSV),
        "training_rows": int(feature_array.shape[0]),
    }

    save_model(model)
    write_json(FEATURE_SCALER_JSON, scaler)
    write_json(TRAINING_CONFIG_JSON, full_config)
    write_json(TRAINING_METRICS_JSON, metrics)
    write_json(ANOMALY_THRESHOLD_JSON, threshold_payload)

    artifacts = {
        "model": file_info(MODEL_PT),
        "feature_scaler": file_info(FEATURE_SCALER_JSON),
        "training_config": file_info(TRAINING_CONFIG_JSON),
        "training_metrics": file_info(TRAINING_METRICS_JSON),
        "anomaly_threshold": file_info(ANOMALY_THRESHOLD_JSON),
        "training_summary": {
            "path": str(TRAINING_SUMMARY_JSON),
            "exists": False,
            "size_bytes": 0,
        },
    }

    quality = {
        "labels_used_as_features": False,
        "attacker_role_used_as_feature": False,
        "uses_inference_edges_for_training": False,
        "forbidden_feature_columns": FORBIDDEN_FEATURE_COLUMNS,
        "forbidden_feature_columns_used": [],
        "forbidden_feature_columns_present_in_input": forbidden_in_input,
        "dataset_malicious_edges_in_train": dataset_summary.get("quality", {}).get("malicious_edges_in_train"),
        "dataset_attacker_edges_in_train": dataset_summary.get("quality", {}).get("attacker_edges_in_train"),
    }

    summary = {
        "status": "ok",
        "step": "train_gnn_model",
        "model_type": CONFIG["model_type"],
        "input_csv": str(TRAIN_EDGES_CSV),
        "dataset_summary_json": str(DATASET_SUMMARY_JSON),
        "output_dir": str(MODEL_DIR),
        "rows_used": int(feature_array.shape[0]),
        "features_used": MODEL_FEATURE_COLUMNS,
        "metrics": metrics,
        "threshold": threshold_payload,
        "quality": quality,
        "artifacts": artifacts,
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
        error_payload = {
            "status": "error",
            "step": "train_gnn_model",
            "message": str(exc),
        }
        print(json.dumps(error_payload, indent=2, ensure_ascii=False), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
