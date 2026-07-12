from pathlib import Path
import json
import sys

import numpy as np
import pandas as pd

try:
    import torch
    from torch import nn
except ModuleNotFoundError as exc:
    torch = None
    nn = None
    TORCH_IMPORT_ERROR = exc
else:
    TORCH_IMPORT_ERROR = None


ROOT = Path(__file__).resolve().parents[3]
DATASET_DIR = ROOT / "data" / "gnn" / "fox_graph"
MODEL_DIR = ROOT / "models" / "baselines" / "edge_autoencoder_baseline_v1"

INFERENCE_EDGES_CSV = DATASET_DIR / "gnn_inference_edges.csv"
DATASET_SUMMARY_JSON = DATASET_DIR / "gnn_dataset_summary.json"
SCORES_CSV = DATASET_DIR / "gnn_anomaly_scores.csv"
INFERENCE_SUMMARY_JSON = DATASET_DIR / "gnn_inference_summary.json"

MODEL_PT = MODEL_DIR / "model.pt"
FEATURE_SCALER_JSON = MODEL_DIR / "feature_scaler.json"
ANOMALY_THRESHOLD_JSON = MODEL_DIR / "anomaly_threshold.json"
TRAINING_CONFIG_JSON = MODEL_DIR / "training_config.json"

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

OUTPUT_COLUMNS = [
    "edgeId",
    "windowId",
    "srcNodeId",
    "dstNodeId",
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
    "dominantLabel",
    "dominantAttackPhase",
    "timelinePhase",
    "evalIsMalicious",
    "evalIsAttackerRelated",
    "maliciousFlows",
    "attackerFlows",
    "trainEligibleFlows",
]

BATCH_SIZE = 8192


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


def ensure_torch_available():
    if TORCH_IMPORT_ERROR is not None:
        raise RuntimeError(
            "Falta la dependencia PyTorch. Instala el paquete 'torch' en el "
            "entorno del contenedor TFG-gnn para ejecutar la inferencia."
        )


def validate_required_files():
    required = [
        INFERENCE_EDGES_CSV,
        DATASET_SUMMARY_JSON,
        MODEL_PT,
        FEATURE_SCALER_JSON,
        ANOMALY_THRESHOLD_JSON,
        TRAINING_CONFIG_JSON,
    ]
    missing = [str(path) for path in required if not path.exists()]
    if missing:
        raise FileNotFoundError(f"Faltan artefactos requeridos para inferencia: {missing}")


def validate_contract(dataset_summary, scaler, threshold_payload, training_config):
    if dataset_summary.get("status") != "ok":
        raise RuntimeError(
            f"gnn_dataset_summary.json no tiene status ok: {dataset_summary.get('status')}"
        )

    expected_sources = [
        dataset_summary.get("quality", {}).get("model_feature_columns"),
        scaler.get("feature_columns"),
        training_config.get("feature_columns"),
    ]

    for source_features in expected_sources:
        if source_features is not None and source_features != MODEL_FEATURE_COLUMNS:
            raise RuntimeError(
                "Las features guardadas en los artefactos no coinciden con "
                "las features permitidas para el modelo."
            )

    forbidden_used = sorted(set(MODEL_FEATURE_COLUMNS) & set(FORBIDDEN_FEATURE_COLUMNS))
    if forbidden_used:
        raise RuntimeError(f"Features prohibidas declaradas para inferencia: {forbidden_used}")

    if training_config.get("labels_used_as_features") is not False:
        raise RuntimeError("training_config indica labels_used_as_features distinto de false.")

    if training_config.get("attacker_role_used_as_feature") is not False:
        raise RuntimeError("training_config indica attacker_role_used_as_feature distinto de false.")

    threshold = float(threshold_payload.get("threshold", 0))
    if not np.isfinite(threshold) or threshold <= 0:
        raise RuntimeError(f"Threshold inválido para inferencia: {threshold_payload.get('threshold')}")

    return threshold


def load_inference_features(dataset_summary):
    df = pd.read_csv(INFERENCE_EDGES_CSV)

    expected_rows = dataset_summary.get("edges", {}).get("inference")
    if expected_rows is not None and int(expected_rows) != int(len(df)):
        raise RuntimeError(
            "El número de filas de gnn_inference_edges.csv no coincide con "
            f"el summary. summary={expected_rows}, csv={len(df)}"
        )

    missing_features = [col for col in MODEL_FEATURE_COLUMNS if col not in df.columns]
    if missing_features:
        raise RuntimeError(f"Faltan features requeridas en gnn_inference_edges.csv: {missing_features}")

    missing_output_columns = [col for col in OUTPUT_COLUMNS if col not in df.columns and col not in {
        "reconstructionError",
        "anomalyThreshold",
        "anomalyScore",
        "isAnomaly",
    }]
    if missing_output_columns:
        raise RuntimeError(f"Faltan columnas explicativas requeridas: {missing_output_columns}")

    forbidden_present = [col for col in FORBIDDEN_FEATURE_COLUMNS if col in df.columns]
    feature_df = df[MODEL_FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce")
    feature_array = feature_df.to_numpy(dtype=np.float32)

    if not np.isfinite(feature_array).all():
        finite_mask = np.isfinite(feature_array)
        bad_columns = [
            column
            for idx, column in enumerate(MODEL_FEATURE_COLUMNS)
            if not finite_mask[:, idx].all()
        ]
        raise RuntimeError(f"Hay valores NaN o infinitos en features numéricas: {bad_columns}")

    if len(feature_array) == 0:
        raise RuntimeError("gnn_inference_edges.csv no contiene filas para inferencia.")

    return df, feature_array, forbidden_present


def apply_saved_scaler(feature_array, scaler):
    mean = np.array(
        [float(scaler["mean"][column]) for column in MODEL_FEATURE_COLUMNS],
        dtype=np.float32,
    )
    std = np.array(
        [float(scaler["std"][column]) for column in MODEL_FEATURE_COLUMNS],
        dtype=np.float32,
    )
    std[std == 0.0] = 1.0

    scaled = (feature_array - mean) / std
    if not np.isfinite(scaled).all():
        raise RuntimeError("La matriz normalizada de inferencia contiene NaN o infinitos.")

    return scaled.astype(np.float32)


def load_model(training_config):
    checkpoint = torch.load(MODEL_PT, map_location="cpu")
    architecture = checkpoint.get("architecture", {})
    hidden_dims = architecture.get("hidden_dims") or training_config.get("hidden_dims")
    input_dim = int(architecture.get("input_dim") or len(MODEL_FEATURE_COLUMNS))

    if input_dim != len(MODEL_FEATURE_COLUMNS):
        raise RuntimeError(f"input_dim del modelo no coincide con las features: {input_dim}")

    if hidden_dims != training_config.get("hidden_dims"):
        raise RuntimeError("La arquitectura del checkpoint no coincide con training_config.")

    model = EdgeAutoencoder(
        input_dim=input_dim,
        hidden_dims=hidden_dims,
    )
    model.load_state_dict(checkpoint["model_state_dict"])
    model.eval()
    return model


def compute_reconstruction_errors(model, scaled_features):
    errors = []

    with torch.no_grad():
        for start in range(0, len(scaled_features), BATCH_SIZE):
            batch = torch.tensor(
                scaled_features[start:start + BATCH_SIZE],
                dtype=torch.float32,
            )
            reconstruction = model(batch)
            batch_errors = torch.mean((reconstruction - batch) ** 2, dim=1)
            errors.append(batch_errors.cpu().numpy())

    return np.concatenate(errors).astype(np.float64)


def parse_bool(value):
    if isinstance(value, bool):
        return value
    if value is None or pd.isna(value):
        return False
    text = str(value).strip().lower()
    return text in {"true", "1", "yes", "y", "si", "sí"}


def build_error_stats(errors):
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

    return [
        {
            column: str(index),
            "count": int(value),
        }
        for index, value in counts.items()
    ]


def build_eval_metrics(df):
    if "evalIsMalicious" not in df.columns:
        return {
            "available": False,
            "reason": "evalIsMalicious no existe en el CSV de inferencia.",
        }

    y_true = df["evalIsMalicious"].apply(parse_bool).to_numpy(dtype=bool)
    y_pred = df["isAnomaly"].to_numpy(dtype=bool)

    true_positives = int(np.logical_and(y_pred, y_true).sum())
    false_positives = int(np.logical_and(y_pred, ~y_true).sum())
    true_negatives = int(np.logical_and(~y_pred, ~y_true).sum())
    false_negatives = int(np.logical_and(~y_pred, y_true).sum())

    precision_denominator = true_positives + false_positives
    recall_denominator = true_positives + false_negatives

    precision = true_positives / precision_denominator if precision_denominator else 0.0
    recall = true_positives / recall_denominator if recall_denominator else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "available": True,
        "true_positives": true_positives,
        "false_positives": false_positives,
        "true_negatives": true_negatives,
        "false_negatives": false_negatives,
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
    }


def build_scores_dataframe(df, reconstruction_errors, threshold):
    scores_df = df.copy()
    scores_df["reconstructionError"] = reconstruction_errors
    scores_df["anomalyThreshold"] = threshold
    scores_df["isAnomaly"] = scores_df["reconstructionError"] >= threshold
    scores_df["anomalyScore"] = scores_df["reconstructionError"] / threshold

    return scores_df[OUTPUT_COLUMNS]


def run_inference():
    ensure_torch_available()
    validate_required_files()

    dataset_summary = read_json(DATASET_SUMMARY_JSON)
    scaler = read_json(FEATURE_SCALER_JSON)
    threshold_payload = read_json(ANOMALY_THRESHOLD_JSON)
    training_config = read_json(TRAINING_CONFIG_JSON)

    threshold = validate_contract(
        dataset_summary=dataset_summary,
        scaler=scaler,
        threshold_payload=threshold_payload,
        training_config=training_config,
    )

    inference_df, feature_array, forbidden_present = load_inference_features(dataset_summary)
    scaled_features = apply_saved_scaler(feature_array, scaler)
    model = load_model(training_config)
    reconstruction_errors = compute_reconstruction_errors(model, scaled_features)

    scores_df = build_scores_dataframe(
        df=inference_df,
        reconstruction_errors=reconstruction_errors,
        threshold=threshold,
    )
    SCORES_CSV.parent.mkdir(parents=True, exist_ok=True)
    scores_df.to_csv(SCORES_CSV, index=False)

    anomaly_df = scores_df[scores_df["isAnomaly"]]
    total_rows = int(len(scores_df))
    anomaly_rows = int(len(anomaly_df))
    anomaly_rate = anomaly_rows / total_rows if total_rows else 0.0

    eval_metrics = build_eval_metrics(scores_df)
    metrics = {
        "reconstruction_error": build_error_stats(reconstruction_errors),
        "evaluation": eval_metrics,
    }

    artifacts = {
        "gnn_anomaly_scores": file_info(SCORES_CSV),
        "gnn_inference_summary": {
            "path": str(INFERENCE_SUMMARY_JSON),
            "exists": False,
            "size_bytes": 0,
        },
        "model": file_info(MODEL_PT),
        "feature_scaler": file_info(FEATURE_SCALER_JSON),
        "anomaly_threshold": file_info(ANOMALY_THRESHOLD_JSON),
        "training_config": file_info(TRAINING_CONFIG_JSON),
    }

    quality = {
        "labels_used_as_features": False,
        "attacker_role_used_as_feature": False,
        "forbidden_feature_columns": FORBIDDEN_FEATURE_COLUMNS,
        "forbidden_feature_columns_used": [],
        "forbidden_feature_columns_present_in_input": forbidden_present,
        "feature_columns": MODEL_FEATURE_COLUMNS,
    }

    summary = {
        "status": "ok",
        "step": "run_gnn_inference",
        "input_csv": str(INFERENCE_EDGES_CSV),
        "totalRows": total_rows,
        "anomalyRows": anomaly_rows,
        "anomalyRate": float(anomaly_rate),
        "threshold": float(threshold),
        "metrics": metrics,
        "topAnomalyLabels": top_counts(anomaly_df, "dominantLabel"),
        "topAnomalyAttackPhases": top_counts(anomaly_df, "dominantAttackPhase"),
        "artifacts": artifacts,
        "quality": quality,
    }

    write_json(INFERENCE_SUMMARY_JSON, summary)
    summary["artifacts"]["gnn_inference_summary"] = file_info(INFERENCE_SUMMARY_JSON)
    write_json(INFERENCE_SUMMARY_JSON, summary)

    return summary


def main():
    try:
        summary = run_inference()
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except Exception as exc:
        error_payload = {
            "status": "error",
            "step": "run_gnn_inference",
            "message": str(exc),
        }
        print(json.dumps(error_payload, indent=2, ensure_ascii=False), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
