from __future__ import annotations

import argparse
import html
import json
import math
import random
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch_geometric.data import Data

try:
    from sklearn.metrics import average_precision_score, roc_auc_score
except Exception:  # pragma: no cover
    average_precision_score = None
    roc_auc_score = None

try:
    from torch_geometric.nn import GATv2Conv, GINEConv, SAGEConv, TransformerConv
except Exception as exc:  # pragma: no cover
    GINEConv = None
    TransformerConv = None
    GATv2Conv = None
    SAGEConv = None
    PYG_IMPORT_ERROR = exc
else:
    PYG_IMPORT_ERROR = None


ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data" / "gnn" / "netflow_fox"
MODEL_DIR = ROOT / "models" / "fox_gnn_v2_netflow"
NETFLOW_CSV = ROOT / "data" / "processed" / "fox" / "netflow_fox.csv"
VALIDATION_CSV = ROOT / "data" / "processed" / "fox" / "validacion_fox.csv"

PYG_DATA = DATA_DIR / "pyg_data.pt"
NODE_MAPPING_JSON = DATA_DIR / "node_mapping.json"
EDGE_MAPPING_CSV = DATA_DIR / "edge_mapping.csv"
TRAIN_EDGES_CSV = DATA_DIR / "train_edges.csv"
INFERENCE_EDGES_CSV = DATA_DIR / "inference_edges.csv"
SCORES_CSV = DATA_DIR / "gnn_scores.csv"
SCORES_BY_FLOW_CSV = DATA_DIR / "gnn_scores_by_flow.csv"
EVAL_REL_WINDOW_CSV = DATA_DIR / "gnn_evaluation_relation_window.csv"
EVAL_FLOW_LEVEL_CSV = DATA_DIR / "gnn_evaluation_flow_level.csv"
METRICS_JSON = DATA_DIR / "gnn_metrics.json"
THRESHOLD_SWEEP_JSON = DATA_DIR / "threshold_sweep.json"
LEAKAGE_AUDIT_JSON = DATA_DIR / "leakage_audit.json"
FOLD_COMPARISON_SUMMARY_JSON = DATA_DIR / "fold_comparison_summary.json"

MODEL_PT = MODEL_DIR / "model.pt"
MODEL_CONFIG_JSON = MODEL_DIR / "model_config.json"
FEATURE_CONFIG_JSON = MODEL_DIR / "feature_config.json"
TRAINING_SUMMARY_JSON = MODEL_DIR / "training_summary.json"
TRAINING_METRICS_JSON = MODEL_DIR / "training_metrics.json"

SEED = 42
FORBIDDEN_TOKENS = [
    "role",
    "network",
    "label",
    "attack",
    "phase",
    "malicious",
    "attacker",
    "ground_truth",
    "knownscenario",
    "enterpriseasset",
    "networkzone",
    "scope",
    "servicekind",
]

NODE_FEATURE_COLUMNS = [
    "is_device",
    "is_service",
    "log_train_bytes_out",
    "log_train_packets_out",
    "log_train_flows_out",
    "log_train_service_fanout",
    "log_train_bytes_in",
    "log_train_packets_in",
    "log_train_flows_in",
    "log_train_source_indegree",
]

EDGE_FEATURE_COLUMNS = [
    "log_total_bytes",
    "log_total_packets",
    "flows",
    "duration_sec",
    "avg_bytes_per_flow",
    "avg_packets_per_flow",
    "dst_port_log",
    "proto_tcp",
    "proto_udp",
    "source_tcp_complete",
    "source_tcp_nocomplete",
    "source_udp_complete",
    "relation_frequency_prior",
    "src_fanout_prior",
    "dst_service_indegree_prior",
    "is_relation_first_seen",
]


def set_seed(seed: int = SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def detect_forbidden(columns: list[str]) -> list[str]:
    found = []
    for column in columns:
        lower = column.lower()
        if any(token in lower for token in FORBIDDEN_TOKENS):
            found.append(column)
    return sorted(set(found))


def standardize(values: np.ndarray, mean: np.ndarray | None = None, std: np.ndarray | None = None) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    values = values.astype(np.float32)
    if mean is None:
        mean = values.mean(axis=0)
    if std is None:
        std = values.std(axis=0)
    std = np.where(std < 1e-6, 1.0, std)
    return ((values - mean) / std).astype(np.float32), mean.astype(np.float32), std.astype(np.float32)


def bool_series(series: pd.Series) -> pd.Series:
    if series.dtype == bool:
        return series.fillna(False)
    return series.astype(str).str.lower().isin({"true", "1", "yes", "y"})


def resolve_output_dirs(output_subdir: str | None) -> tuple[Path, Path, bool]:
    if not output_subdir:
        return DATA_DIR, MODEL_DIR, False
    relative = Path(output_subdir)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"output_subdir debe ser relativo y seguro: {output_subdir!r}")
    return DATA_DIR / relative, MODEL_DIR / relative, True


def unique_join(values: pd.Series, max_items: int = 8) -> str:
    cleaned = []
    for value in values.dropna().astype(str):
        value = value.strip()
        if value and value.lower() not in {"nan", "none", "benign"} and value not in cleaned:
            cleaned.append(value)
        if len(cleaned) >= max_items:
            break
    return ";".join(cleaned)


def infer_attack_phase_from_label(label: str) -> str:
    text = str(label or "").lower()
    if not text or "benign" in text:
        return ""
    if "host_discover" in text or "network_scan" in text:
        return "network_scans"
    if "service_scan" in text:
        return "service_scans"
    if "wpscan" in text:
        return "wpscan"
    if "dirb" in text:
        return "dirb"
    if "webshell" in text or "web shell" in text:
        return "webshell"
    if "cracking" in text or "brute" in text:
        return "cracking"
    if "reverse_shell" in text or "reverse shell" in text:
        return "reverse_shell"
    if "privilege" in text:
        return "privilege_escalation"
    if "exfiltration" in text or "dnsteal" in text:
        return "dnsteal"
    if "service_stop" in text or "service stop" in text:
        return "service_stop"
    return ""


def parse_time(value: str | None) -> pd.Timestamp | None:
    return pd.Timestamp(value) if value else None


def clean_json(value):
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
    if pd.isna(value) if not isinstance(value, (str, bytes, bool, type(None))) else False:
        return None
    return value


def select_conv_type() -> tuple[str, bool]:
    if PYG_IMPORT_ERROR is not None:
        raise RuntimeError(f"No se pudieron importar capas PyG: {PYG_IMPORT_ERROR!r}")
    if GINEConv is not None:
        return "GINEConv", True
    if TransformerConv is not None:
        return "TransformerConv", True
    if GATv2Conv is not None:
        return "GATv2Conv", True
    if SAGEConv is not None:
        return "EdgeAwareSAGEFallback", False
    raise RuntimeError("No hay capa PyG disponible.")


class EdgeAwareGraphAutoencoder(nn.Module):
    def __init__(self, node_dim: int, edge_dim: int, hidden_dim: int, embedding_dim: int, decoder_hidden_dim: int, dropout: float, conv_type: str):
        super().__init__()
        self.conv_type = conv_type
        self.uses_edge_attr_in_message_passing = conv_type in {"GINEConv", "TransformerConv", "GATv2Conv"}
        self.node_encoder = nn.Linear(node_dim, hidden_dim)
        self.input_norm = nn.LayerNorm(hidden_dim)
        self.dropout = nn.Dropout(dropout)
        if conv_type == "GINEConv":
            self.conv1 = GINEConv(nn=nn.Sequential(nn.Linear(hidden_dim, hidden_dim), nn.ReLU(), nn.Linear(hidden_dim, hidden_dim)), edge_dim=edge_dim)
            self.conv2 = GINEConv(nn=nn.Sequential(nn.Linear(hidden_dim, embedding_dim), nn.ReLU(), nn.Linear(embedding_dim, embedding_dim)), edge_dim=edge_dim)
        elif conv_type == "TransformerConv":
            self.conv1 = TransformerConv(hidden_dim, hidden_dim, heads=1, concat=False, edge_dim=edge_dim)
            self.conv2 = TransformerConv(hidden_dim, embedding_dim, heads=1, concat=False, edge_dim=edge_dim)
        elif conv_type == "GATv2Conv":
            self.conv1 = GATv2Conv(hidden_dim, hidden_dim, heads=1, concat=False, edge_dim=edge_dim)
            self.conv2 = GATv2Conv(hidden_dim, embedding_dim, heads=1, concat=False, edge_dim=edge_dim)
        elif conv_type == "EdgeAwareSAGEFallback":
            self.conv1 = SAGEConv(hidden_dim, hidden_dim)
            self.conv2 = SAGEConv(hidden_dim, embedding_dim)
        else:
            raise ValueError(conv_type)
        self.norm1 = nn.LayerNorm(hidden_dim)
        self.norm2 = nn.LayerNorm(embedding_dim)
        self.residual2 = nn.Linear(hidden_dim, embedding_dim) if hidden_dim != embedding_dim else nn.Identity()
        self.decoder = nn.Sequential(
            nn.Linear(embedding_dim * 4, decoder_hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(decoder_hidden_dim, decoder_hidden_dim),
            nn.ReLU(),
            nn.Linear(decoder_hidden_dim, edge_dim),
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
        return self.norm2(F.relu(h2 + self.residual2(h1)))

    def decode_edges(self, z, score_edge_index):
        src = score_edge_index[0]
        dst = score_edge_index[1]
        z_src = z[src]
        z_dst = z[dst]
        return self.decoder(torch.cat([z_src, z_dst, torch.abs(z_src - z_dst), z_src * z_dst], dim=1))

    def forward(self, x, edge_index, edge_attr, score_edge_index):
        z = self.encode(x, edge_index, edge_attr)
        return self.decode_edges(z, score_edge_index)


def load_inputs(validation_csv: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    if not NETFLOW_CSV.exists():
        raise FileNotFoundError(NETFLOW_CSV)
    if not validation_csv.exists():
        raise FileNotFoundError(validation_csv)
    netflow = pd.read_csv(NETFLOW_CSV, parse_dates=["start_time", "end_time", "window_start", "window_end"])
    validation = pd.read_csv(validation_csv, parse_dates=["start_time"])
    forbidden_netflow = detect_forbidden(list(netflow.columns))
    if forbidden_netflow:
        raise RuntimeError(f"netflow_fox.csv contiene columnas prohibidas: {forbidden_netflow}")
    return netflow, validation


def build_relation_windows(netflow: pd.DataFrame) -> pd.DataFrame:
    df = netflow.copy()
    df["serviceId"] = df["dst_ip"].astype(str) + ":" + df["dst_port"].astype("int64").astype(str) + "/" + df["protocol"].astype(str)
    source_flags = pd.get_dummies(df["source_file"], prefix="source")
    for column in ["source_tcp_complete", "source_tcp_nocomplete", "source_udp_complete"]:
        df[column] = source_flags[column] if column in source_flags else 0
    grouped = (
        df.groupby(["window_id", "window_start", "window_end", "src_ip", "dst_ip", "dst_port", "protocol", "serviceId"], as_index=False)
        .agg(
            flows=("flows", "sum"),
            total_bytes=("total_bytes", "sum"),
            total_packets=("total_packets", "sum"),
            bytes_src_to_dst=("bytes_src_to_dst", "sum"),
            bytes_dst_to_src=("bytes_dst_to_src", "sum"),
            packets_src_to_dst=("packets_src_to_dst", "sum"),
            packets_dst_to_src=("packets_dst_to_src", "sum"),
            duration_sec=("duration_sec", "sum"),
            avg_bytes_per_flow=("avg_bytes_per_flow", "mean"),
            avg_packets_per_flow=("avg_packets_per_flow", "mean"),
            source_tcp_complete=("source_tcp_complete", "max"),
            source_tcp_nocomplete=("source_tcp_nocomplete", "max"),
            source_udp_complete=("source_udp_complete", "max"),
            first_seen=("start_time", "min"),
            last_seen=("end_time", "max"),
        )
        .sort_values(["window_start", "src_ip", "serviceId"])
        .reset_index(drop=True)
    )
    grouped["edge_id"] = [f"edge_{i:06d}" for i in range(len(grouped))]
    grouped["relation_key"] = grouped["src_ip"].astype(str) + "|" + grouped["serviceId"].astype(str)
    grouped["validationJoinKey"] = grouped["window_id"].astype(str) + "|" + grouped["src_ip"].astype(str) + "|" + grouped["dst_ip"].astype(str) + "|" + grouped["dst_port"].astype(str) + "|" + grouped["protocol"].astype(str)
    relation_counts: dict[str, int] = {}
    src_seen: dict[str, set[str]] = {}
    service_seen: dict[str, set[str]] = {}
    rel_prior = []
    src_fanout = []
    service_indegree = []
    for row in grouped.itertuples(index=False):
        rel_key = row.relation_key
        src = row.src_ip
        service = row.serviceId
        rel_prior.append(relation_counts.get(rel_key, 0))
        src_fanout.append(len(src_seen.get(src, set())))
        service_indegree.append(len(service_seen.get(service, set())))
        relation_counts[rel_key] = relation_counts.get(rel_key, 0) + 1
        src_seen.setdefault(src, set()).add(service)
        service_seen.setdefault(service, set()).add(src)
    grouped["relation_frequency_prior"] = rel_prior
    grouped["src_fanout_prior"] = src_fanout
    grouped["dst_service_indegree_prior"] = service_indegree
    grouped["is_relation_first_seen"] = (grouped["relation_frequency_prior"] == 0).astype(int)
    return grouped


def build_node_mapping(edges: pd.DataFrame, train_edges: pd.DataFrame) -> tuple[dict[str, int], pd.DataFrame]:
    node_ids = sorted(set("device:" + edges["src_ip"].astype(str)) | set("device:" + edges["dst_ip"].astype(str)) | set("service:" + edges["serviceId"].astype(str)))
    mapping = {node_id: idx for idx, node_id in enumerate(node_ids)}
    features = pd.DataFrame({"node_id": node_ids})
    features["is_device"] = features["node_id"].str.startswith("device:").astype(float)
    features["is_service"] = features["node_id"].str.startswith("service:").astype(float)
    features["ip_or_service"] = features["node_id"].str.replace(r"^(device:|service:)", "", regex=True)

    src_agg = train_edges.groupby("src_ip").agg(
        log_train_bytes_out=("total_bytes", lambda x: math.log1p(float(x.sum()))),
        log_train_packets_out=("total_packets", lambda x: math.log1p(float(x.sum()))),
        log_train_flows_out=("flows", lambda x: math.log1p(float(x.sum()))),
        log_train_service_fanout=("serviceId", lambda x: math.log1p(float(x.nunique()))),
    )
    svc_agg = train_edges.groupby("serviceId").agg(
        log_train_bytes_in=("total_bytes", lambda x: math.log1p(float(x.sum()))),
        log_train_packets_in=("total_packets", lambda x: math.log1p(float(x.sum()))),
        log_train_flows_in=("flows", lambda x: math.log1p(float(x.sum()))),
        log_train_source_indegree=("src_ip", lambda x: math.log1p(float(x.nunique()))),
    )
    for col in NODE_FEATURE_COLUMNS[2:]:
        features[col] = 0.0
    for ip, row in src_agg.iterrows():
        node = "device:" + str(ip)
        if node in mapping:
            idx = features.index[features["node_id"] == node][0]
            for col in src_agg.columns:
                features.at[idx, col] = float(row[col])
    for service, row in svc_agg.iterrows():
        node = "service:" + str(service)
        if node in mapping:
            idx = features.index[features["node_id"] == node][0]
            for col in svc_agg.columns:
                features.at[idx, col] = float(row[col])
    return mapping, features


def build_edge_features(edges: pd.DataFrame) -> np.ndarray:
    feat = pd.DataFrame(index=edges.index)
    feat["log_total_bytes"] = np.log1p(edges["total_bytes"].astype(float))
    feat["log_total_packets"] = np.log1p(edges["total_packets"].astype(float))
    feat["flows"] = np.log1p(edges["flows"].astype(float))
    feat["duration_sec"] = np.log1p(edges["duration_sec"].astype(float).clip(lower=0))
    feat["avg_bytes_per_flow"] = np.log1p(edges["avg_bytes_per_flow"].astype(float).clip(lower=0))
    feat["avg_packets_per_flow"] = np.log1p(edges["avg_packets_per_flow"].astype(float).clip(lower=0))
    feat["dst_port_log"] = np.log1p(edges["dst_port"].astype(float).clip(lower=0))
    feat["proto_tcp"] = (edges["protocol"].astype(str).str.lower() == "tcp").astype(float)
    feat["proto_udp"] = (edges["protocol"].astype(str).str.lower() == "udp").astype(float)
    for col in ["source_tcp_complete", "source_tcp_nocomplete", "source_udp_complete"]:
        feat[col] = edges[col].astype(float)
    feat["relation_frequency_prior"] = np.log1p(edges["relation_frequency_prior"].astype(float))
    feat["src_fanout_prior"] = np.log1p(edges["src_fanout_prior"].astype(float))
    feat["dst_service_indegree_prior"] = np.log1p(edges["dst_service_indegree_prior"].astype(float))
    feat["is_relation_first_seen"] = edges["is_relation_first_seen"].astype(float)
    return feat[EDGE_FEATURE_COLUMNS].to_numpy(dtype=np.float32)


def build_ground_truth(netflow: pd.DataFrame, validation: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    val_cols = ["flow_id", "is_malicious", "is_attacker_flow", "label", "attack_phase"]
    available = [c for c in val_cols if c in validation.columns]
    base_columns = ["flow_id", "start_time", "window_id", "window_start", "src_ip", "dst_ip", "dst_port", "protocol"]
    if "serviceId" in netflow.columns:
        base_columns.append("serviceId")
    merged = netflow[base_columns].merge(validation[available], on="flow_id", how="left")
    merged["is_malicious"] = bool_series(merged.get("is_malicious", pd.Series(False, index=merged.index)))
    merged["is_attacker_flow"] = bool_series(merged.get("is_attacker_flow", pd.Series(False, index=merged.index)))
    if "label" not in merged.columns:
        merged["label"] = ""
    if "attack_phase" not in merged.columns:
        merged["attack_phase"] = ""
    merged["attack_phase"] = merged["attack_phase"].fillna("").astype(str)
    inferred_phase = merged["label"].fillna("").astype(str).map(infer_attack_phase_from_label)
    merged["attack_phase"] = np.where(merged["attack_phase"].str.strip() == "", inferred_phase, merged["attack_phase"])
    merged["ground_truth_anomaly"] = merged["is_malicious"] | merged["is_attacker_flow"]
    merged["validationJoinKey"] = merged["window_id"].astype(str) + "|" + merged["src_ip"].astype(str) + "|" + merged["dst_ip"].astype(str) + "|" + merged["dst_port"].astype(str) + "|" + merged["protocol"].astype(str)
    rel_truth = (
        merged.groupby("validationJoinKey", as_index=False)
        .agg(
            ground_truth_anomaly=("ground_truth_anomaly", "max"),
            malicious_flows_eval=("is_malicious", "sum"),
            attacker_flows_eval=("is_attacker_flow", "sum"),
            label_summary=("label", unique_join),
            attack_phase=("attack_phase", unique_join),
        )
    )
    return rel_truth, merged


def metrics_from_predictions(y_true: np.ndarray, y_pred: np.ndarray, scores: np.ndarray) -> dict:
    y_true = y_true.astype(bool)
    y_pred = y_pred.astype(bool)
    tp = int(np.logical_and(y_pred, y_true).sum())
    fp = int(np.logical_and(y_pred, ~y_true).sum())
    tn = int(np.logical_and(~y_pred, ~y_true).sum())
    fn = int(np.logical_and(~y_pred, y_true).sum())
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    pr_auc = None
    roc_auc = None
    if len(np.unique(y_true)) > 1:
        if average_precision_score is not None:
            pr_auc = float(average_precision_score(y_true, scores))
        if roc_auc_score is not None:
            roc_auc = float(roc_auc_score(y_true, scores))
    return {
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": float(precision),
        "recall": float(recall),
        "f1_score": float(f1),
        "f1": float(f1),
        "pr_auc": pr_auc,
        "roc_auc": roc_auc,
    }


def reconstruction_errors(model: EdgeAwareGraphAutoencoder, data: Data, edge_index: torch.Tensor, edge_attr: torch.Tensor, batch_size: int = 32768) -> np.ndarray:
    model.eval()
    all_errors = []
    with torch.no_grad():
        z = model.encode(data.x, data.edge_index, data.edge_attr)
        for start in range(0, int(edge_index.shape[1]), batch_size):
            end = min(start + batch_size, int(edge_index.shape[1]))
            pred = model.decode_edges(z, edge_index[:, start:end])
            target = edge_attr[start:end]
            all_errors.append(torch.mean((pred - target) ** 2, dim=1).cpu())
    return torch.cat(all_errors).numpy().astype(np.float64)


def metrics_for_scores(scores: pd.DataFrame) -> dict:
    if scores.empty:
        return {
            "rows": 0,
            "anomalies_detected": 0,
            "ground_truth_anomalies": 0,
            **metrics_from_predictions(np.array([], dtype=bool), np.array([], dtype=bool), np.array([], dtype=np.float64)),
        }
    result = metrics_from_predictions(
        scores["ground_truth_anomaly"].to_numpy(dtype=bool),
        scores["isAnomaly"].to_numpy(dtype=bool),
        scores["reconstructionError"].to_numpy(dtype=np.float64),
    )
    result.update(
        {
            "rows": int(len(scores)),
            "anomalies_detected": int(scores["isAnomaly"].sum()),
            "ground_truth_anomalies": int(scores["ground_truth_anomaly"].sum()),
            "anomaly_rate": float(scores["isAnomaly"].mean()) if len(scores) else 0.0,
        }
    )
    if not scores["ground_truth_anomaly"].any():
        result["false_positive_rate"] = float(scores["isAnomaly"].mean()) if len(scores) else 0.0
    return result


def period_metrics(scores: pd.DataFrame) -> dict:
    day17_start = pd.Timestamp("2022-01-17T09:04:46")
    day17_end = pd.Timestamp("2022-01-17T10:00:00")
    day18_start = pd.Timestamp("2022-01-18T11:59:00")
    day18_end = pd.Timestamp("2022-01-18T13:14:53")
    benign = scores[~scores["ground_truth_anomaly"].astype(bool)]
    day17 = scores[(scores["window_start"] >= day17_start) & (scores["window_start"] <= day17_end)]
    day18 = scores[(scores["window_start"] >= day18_start) & (scores["window_start"] <= day18_end)]
    return {
        "test_complete": metrics_for_scores(scores),
        "benign_test_blocks": metrics_for_scores(benign),
        "attack_day_17": metrics_for_scores(day17),
        "attack_day_18": metrics_for_scores(day18),
    }


def phase_recall(scores: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    phases = [
        "service_stop",
        "dnsteal",
        "network_scans",
        "service_scans",
        "wpscan",
        "dirb",
        "webshell",
        "cracking",
        "reverse_shell",
        "privilege_escalation",
    ]
    rows = []
    phase_text = scores["attack_phase"].fillna("").astype(str).str.lower()
    for phase in phases:
        mask = phase_text.str.contains(phase, regex=False) & scores["ground_truth_anomaly"].astype(bool)
        subset = scores[mask]
        positives = int(len(subset))
        tp = int(subset["isAnomaly"].sum()) if positives else 0
        rows.append(
            {
                "attack_phase": phase,
                "ground_truth_relation_windows": positives,
                "detected_relation_windows": tp,
                "missed_relation_windows": int(positives - tp),
                "recall": float(tp / positives) if positives else None,
                "mean_score": float(subset["anomalyScore"].mean()) if positives else None,
                "max_score": float(subset["anomalyScore"].max()) if positives else None,
            }
        )
    table = pd.DataFrame(rows)
    summary = {
        "phasesEvaluated": phases,
        "lowestRecallPhases": table.dropna(subset=["recall"]).sort_values(["recall", "ground_truth_relation_windows"], ascending=[True, False]).head(5).to_dict(orient="records"),
        "validation": "PHASE RECALL OK",
    }
    return table, summary


def top_counts(df: pd.DataFrame, column: str, limit: int = 10) -> list[dict]:
    if df.empty or column not in df.columns:
        return []
    counts = df[column].fillna("").astype(str).value_counts().head(limit)
    return [{"value": idx, "count": int(value)} for idx, value in counts.items()]


def false_positive_reason(row: pd.Series) -> str:
    reasons = []
    if float(row.get("total_bytes", 0) or 0) <= 0:
        reasons.append("trafico_sin_bytes_o_posible_scan")
    if int(row.get("is_relation_first_seen", 0) or 0) == 1:
        reasons.append("relacion_no_observada_en_entrenamiento")
    if float(row.get("relation_frequency_prior", 0) or 0) == 0:
        reasons.append("sin_historial_previo_de_relacion")
    if not reasons:
        reasons.append("patron_benigno_con_score_alto_por_entrenamiento_corto")
    return "; ".join(reasons)


def false_negative_reason(row: pd.Series) -> str:
    score = float(row.get("anomalyScore", 0) or 0)
    reasons = []
    if score >= 0.8:
        reasons.append("score_alto_pero_por_debajo_del_threshold")
    if float(row.get("relation_frequency_prior", 0) or 0) > 0:
        reasons.append("relacion_con_historial_parecida_a_trafico_entrenado")
    if float(row.get("total_bytes", 0) or 0) <= 0:
        reasons.append("actividad_anomala_con_pocos_o_cero_bytes")
    if not reasons:
        reasons.append("fase_o_patron_no_separado_por_el_error_de_reconstruccion")
    return "; ".join(reasons)


def score_stats(scores: pd.Series) -> dict:
    if scores.empty:
        return {"count": 0, "mean": None, "median": None, "p50": None, "p75": None, "p90": None, "p95": None, "p99": None, "max": None}
    values = scores.astype(float)
    return {
        "count": int(len(values)),
        "mean": float(values.mean()),
        "median": float(values.median()),
        "p50": float(values.quantile(0.50)),
        "p75": float(values.quantile(0.75)),
        "p90": float(values.quantile(0.90)),
        "p95": float(values.quantile(0.95)),
        "p99": float(values.quantile(0.99)),
        "max": float(values.max()),
    }


def score_percentile_against_all(scores: pd.Series, all_scores: pd.Series) -> dict:
    if scores.empty or all_scores.empty:
        return {"meanPercentile": None, "maxPercentile": None}
    all_values = np.sort(all_scores.astype(float).to_numpy())
    target = scores.astype(float).to_numpy()
    percentiles = np.searchsorted(all_values, target, side="right") / len(all_values) * 100.0
    return {"meanPercentile": float(np.mean(percentiles)), "maxPercentile": float(np.max(percentiles))}


def build_dns_detection_summary(scores: pd.DataFrame) -> dict:
    protocol = scores["protocol"].fillna("").astype(str).str.lower()
    dns_mask = (scores["dst_port"].astype(int) == 53) & (protocol == "udp")
    benign_dns = scores[dns_mask & ~scores["ground_truth_anomaly"].astype(bool)]
    malicious_dns = scores[dns_mask & scores["ground_truth_anomaly"].astype(bool)]
    phase_text = scores["attack_phase"].fillna("").astype(str).str.lower()
    dnsteal = scores[phase_text.str.contains("dnsteal", regex=False)]
    network_scans = scores[phase_text.str.contains("network_scans", regex=False)]
    service_scans = scores[phase_text.str.contains("service_scans", regex=False)]
    dnsteal_detected = dnsteal[dnsteal["isAnomaly"].astype(bool)]
    dnsteal_missed = dnsteal[~dnsteal["isAnomaly"].astype(bool)]
    malicious_dns_detected = malicious_dns[malicious_dns["isAnomaly"].astype(bool)]
    malicious_dns_missed = malicious_dns[~malicious_dns["isAnomaly"].astype(bool)]
    benign_dns_fp = benign_dns[benign_dns["isAnomaly"].astype(bool)]
    benign_scores = benign_dns["anomalyScore"].astype(float)
    dnsteal_scores = dnsteal["anomalyScore"].astype(float)
    overlap = None
    if len(benign_scores) and len(dnsteal_scores):
        benign_p95 = float(benign_scores.quantile(0.95))
        dnsteal_p95 = float(dnsteal_scores.quantile(0.95))
        benign_max = float(benign_scores.max())
        dnsteal_min = float(dnsteal_scores.min())
        overlap = {
            "benignDnsP95": benign_p95,
            "dnstealP95": dnsteal_p95,
            "benignDnsMax": benign_max,
            "dnstealMin": dnsteal_min,
            "dnstealBelowBenignDnsMax": bool(float(dnsteal_scores.max()) <= benign_max),
            "dnstealMedianBelowBenignDnsP95": bool(float(dnsteal_scores.median()) <= benign_p95),
            "interpretation": "hay_solapamiento_relevante" if float(dnsteal_scores.median()) <= benign_p95 or float(dnsteal_scores.max()) <= benign_max else "dnsteal_separa_mejor_que_dns_benigno",
        }
    summary = {
        "dnsPortProtocol": "53/udp",
        "totalBenignDnsRelations": int(len(benign_dns)),
        "totalMaliciousDnsRelations": int(len(malicious_dns)),
        "falsePositivesInBenignDns": int(len(benign_dns_fp)),
        "falseNegativesInMaliciousDns": int(len(malicious_dns_missed)),
        "dnsMaliciousRecall": float(len(malicious_dns_detected) / len(malicious_dns)) if len(malicious_dns) else None,
        "benignDnsScoreStats": score_stats(benign_dns["anomalyScore"]),
        "maliciousDnsScoreStats": score_stats(malicious_dns["anomalyScore"]),
        "dnsteal": {
            "totalRelations": int(len(dnsteal)),
            "detectedRelations": int(len(dnsteal_detected)),
            "missedRelations": int(len(dnsteal_missed)),
            "recall": float(len(dnsteal_detected) / len(dnsteal)) if len(dnsteal) else None,
            "scoreStats": score_stats(dnsteal["anomalyScore"]),
            "scorePercentileAgainstAllTest": score_percentile_against_all(dnsteal["anomalyScore"], scores["anomalyScore"]),
            "topMissedServices": top_counts(dnsteal_missed, "serviceId"),
        },
        "scoreDistributionOverlap": overlap,
        "comparison": {
            "dnstealMeanScore": float(dnsteal["anomalyScore"].mean()) if len(dnsteal) else None,
            "dnstealMaxScore": float(dnsteal["anomalyScore"].max()) if len(dnsteal) else None,
            "benignDnsMeanScore": float(benign_dns["anomalyScore"].mean()) if len(benign_dns) else None,
            "benignDnsMaxScore": float(benign_dns["anomalyScore"].max()) if len(benign_dns) else None,
            "networkScansMeanScore": float(network_scans["anomalyScore"].mean()) if len(network_scans) else None,
            "networkScansMaxScore": float(network_scans["anomalyScore"].max()) if len(network_scans) else None,
            "serviceScansMeanScore": float(service_scans["anomalyScore"].mean()) if len(service_scans) else None,
            "serviceScansMaxScore": float(service_scans["anomalyScore"].max()) if len(service_scans) else None,
        },
        "reasonHypothesis": [
            "dnsteal mantiene scores bajos frente al threshold no supervisado",
            "el puerto/protocolo 53/udp es frecuente y se parece a DNS benigno",
            "la agregacion por relacion-ventana puede diluir una senal de baja intensidad",
            "si los bytes/paquetes son parecidos al DNS normal, el error de reconstruccion no sube suficiente",
        ],
        "validation": "DNS DETECTION SUMMARY OK",
    }
    return clean_json(summary)


def build_dns_score_distribution(scores: pd.DataFrame) -> pd.DataFrame:
    protocol = scores["protocol"].fillna("").astype(str).str.lower()
    dns_mask = (scores["dst_port"].astype(int) == 53) & (protocol == "udp")
    dns = scores.loc[dns_mask].copy()
    if dns.empty:
        return pd.DataFrame(
            columns=[
                "window_id",
                "window_start",
                "src_ip",
                "dst_ip",
                "dst_port",
                "protocol",
                "serviceId",
                "dnsClass",
                "total_bytes",
                "total_packets",
                "flows",
                "anomalyScore",
                "reconstructionError",
                "isAnomaly",
                "ground_truth_anomaly",
                "label_summary",
                "attack_phase",
            ]
        )
    phase_text = dns["attack_phase"].fillna("").astype(str).str.lower()
    dns["dnsClass"] = np.where(
        phase_text.str.contains("dnsteal", regex=False),
        "dnsteal",
        np.where(dns["ground_truth_anomaly"].astype(bool), "malicious_dns_other", "benign_dns"),
    )
    columns = [
        "window_id",
        "window_start",
        "src_ip",
        "dst_ip",
        "dst_port",
        "protocol",
        "serviceId",
        "dnsClass",
        "total_bytes",
        "total_packets",
        "flows",
        "anomalyScore",
        "reconstructionError",
        "isAnomaly",
        "ground_truth_anomaly",
        "label_summary",
        "attack_phase",
    ]
    return dns[[c for c in columns if c in dns.columns]].sort_values(["window_start", "src_ip", "dst_ip"]).reset_index(drop=True)


def safe_numeric(df: pd.DataFrame, column: str, default: float = 0.0) -> pd.Series:
    if column not in df.columns:
        return pd.Series(default, index=df.index, dtype=float)
    return pd.to_numeric(df[column], errors="coerce").fillna(default)


def normalize_raw_flow_csv(path: Path) -> pd.DataFrame:
    columns = list(pd.read_csv(path, nrows=0).columns)
    is_udp = path.name.lower().startswith("udp")
    protocol = "udp" if is_udp else "tcp"
    if is_udp:
        required = [
            "#c_ip:1",
            "c_port:2",
            "c_bytes_all:5",
            "c_pkts_all:6",
            "s_ip:10",
            "s_port:11",
            "s_bytes_all:14",
            "s_pkts_all:15",
            "c_durat:4",
            "s_durat:13",
            "timestamp",
            "label",
        ]
        rename = {"#c_ip:1": "src_ip", "c_port:2": "src_port", "s_ip:10": "dst_ip", "s_port:11": "dst_port"}
        c_bytes, s_bytes = "c_bytes_all:5", "s_bytes_all:14"
        c_packets, s_packets = "c_pkts_all:6", "s_pkts_all:15"
        duration_columns = ["c_durat:4", "s_durat:13"]
    else:
        required = [
            "#15#c_ip:1",
            "c_port:2",
            "c_bytes_all:9",
            "c_pkts_all:3",
            "s_ip:15",
            "s_port:16",
            "s_bytes_all:23",
            "s_pkts_all:17",
            "durat:31",
            "timestamp",
            "label",
        ]
        rename = {"#15#c_ip:1": "src_ip", "c_port:2": "src_port", "s_ip:15": "dst_ip", "s_port:16": "dst_port"}
        c_bytes, s_bytes = "c_bytes_all:9", "s_bytes_all:23"
        c_packets, s_packets = "c_pkts_all:3", "s_pkts_all:17"
        duration_columns = ["durat:31"]
    usecols = [c for c in required if c in columns]
    df = pd.read_csv(path, usecols=usecols)
    df = df.rename(columns=rename)
    for column in ["src_ip", "dst_ip", "label"]:
        if column not in df.columns:
            df[column] = ""
    df["source_file"] = path.stem
    df["protocol"] = protocol
    df["timestamp"] = pd.to_datetime(df.get("timestamp"), errors="coerce")
    df["dst_port"] = safe_numeric(df, "dst_port").astype(int)
    df["src_port"] = safe_numeric(df, "src_port").astype(int)
    df["total_bytes"] = safe_numeric(df, c_bytes) + safe_numeric(df, s_bytes)
    df["total_packets"] = safe_numeric(df, c_packets) + safe_numeric(df, s_packets)
    duration = pd.Series(0.0, index=df.index)
    for column in duration_columns:
        duration = duration + safe_numeric(df, column)
    df["duration_raw"] = duration
    df["flows"] = 1
    df["window_start"] = df["timestamp"].dt.floor("min")
    return df[
        [
            "source_file",
            "protocol",
            "timestamp",
            "window_start",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "total_bytes",
            "total_packets",
            "duration_raw",
            "flows",
            "label",
        ]
    ]


def summarize_raw_subset(df: pd.DataFrame) -> dict:
    if df.empty:
        return {
            "flows": 0,
            "minTimestamp": None,
            "maxTimestamp": None,
            "totalBytes": 0.0,
            "totalPackets": 0.0,
            "medianBytesPerFlow": None,
            "meanBytesPerFlow": None,
            "medianPacketsPerFlow": None,
            "meanPacketsPerFlow": None,
            "uniqueRelations": 0,
        }
    return {
        "flows": int(len(df)),
        "minTimestamp": str(df["timestamp"].min()),
        "maxTimestamp": str(df["timestamp"].max()),
        "totalBytes": float(df["total_bytes"].sum()),
        "totalPackets": float(df["total_packets"].sum()),
        "medianBytesPerFlow": float(df["total_bytes"].median()),
        "meanBytesPerFlow": float(df["total_bytes"].mean()),
        "medianPacketsPerFlow": float(df["total_packets"].median()),
        "meanPacketsPerFlow": float(df["total_packets"].mean()),
        "uniqueRelations": int((df["src_ip"].astype(str) + "|" + df["dst_ip"].astype(str) + ":" + df["dst_port"].astype(str) + "/" + df["protocol"].astype(str)).nunique()),
    }


def raw_window_stats(df: pd.DataFrame) -> dict:
    if df.empty:
        return {
            "windows": 0,
            "medianBytesPerWindow": None,
            "meanBytesPerWindow": None,
            "medianPacketsPerWindow": None,
            "meanPacketsPerWindow": None,
            "medianFlowsPerWindow": None,
            "meanFlowsPerWindow": None,
        }
    grouped = df.groupby("window_start", as_index=False).agg(total_bytes=("total_bytes", "sum"), total_packets=("total_packets", "sum"), flows=("flows", "sum"))
    return {
        "windows": int(len(grouped)),
        "medianBytesPerWindow": float(grouped["total_bytes"].median()),
        "meanBytesPerWindow": float(grouped["total_bytes"].mean()),
        "medianPacketsPerWindow": float(grouped["total_packets"].median()),
        "meanPacketsPerWindow": float(grouped["total_packets"].mean()),
        "medianFlowsPerWindow": float(grouped["flows"].median()),
        "meanFlowsPerWindow": float(grouped["flows"].mean()),
    }


def analyze_raw_dns_dnsteal(train_start: pd.Timestamp, train_end: pd.Timestamp, output_json: Path, output_csv: Path) -> dict:
    raw_dir = ROOT / "data" / "raw" / "fox"
    expected = ["tcp_complete.csv", "tcp_nocomplete.csv", "udp_complete.csv"]
    frames = []
    files = []
    for name in expected:
        path = raw_dir / name
        files.append({"path": str(path), "exists": path.exists()})
        if path.exists():
            frames.append(normalize_raw_flow_csv(path))
    if not frames:
        summary = {"status": "warning", "message": "No se encontraron CSV raw FOX", "files": files}
        output_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        pd.DataFrame().to_csv(output_csv, index=False)
        return summary
    raw = pd.concat(frames, ignore_index=True)
    label_text = raw["label"].fillna("").astype(str).str.lower()
    data_exfil = raw[label_text.str.contains("data exfiltration", regex=False) | label_text.str.contains("dnsteal", regex=False)].copy()
    dns_all = raw[(raw["protocol"] == "udp") & (raw["dst_port"].astype(int) == 53)].copy()
    dns_label = dns_all["label"].fillna("").astype(str).str.lower()
    benign_dns = dns_all[~dns_label.str.contains("data exfiltration", regex=False) & ~dns_label.str.contains("dnsteal", regex=False)].copy()
    official_start = pd.Timestamp("2022-01-17T09:04:48")
    official_end = pd.Timestamp("2022-01-17T10:00:00")
    in_official = data_exfil[(data_exfil["timestamp"] >= official_start) & (data_exfil["timestamp"] <= official_end)]
    before_official = data_exfil[data_exfil["timestamp"] < official_start]
    after_official = data_exfil[data_exfil["timestamp"] > official_end]
    in_train = data_exfil[(data_exfil["timestamp"] >= train_start) & (data_exfil["timestamp"] <= train_end)]
    aggregate = (
        pd.concat(
            [
                data_exfil.assign(category="data_exfiltration"),
                benign_dns.assign(category="benign_dns_53_udp"),
            ],
            ignore_index=True,
        )
        .groupby(["category", "source_file", "window_start", "src_ip", "dst_ip", "dst_port", "protocol"], as_index=False)
        .agg(flows=("flows", "sum"), total_bytes=("total_bytes", "sum"), total_packets=("total_packets", "sum"), mean_duration_raw=("duration_raw", "mean"))
        .sort_values(["category", "window_start", "src_ip", "dst_ip"])
    )
    aggregate.to_csv(output_csv, index=False)
    top_pairs = (
        data_exfil.groupby(["src_ip", "dst_ip", "dst_port", "protocol"], as_index=False)
        .agg(flows=("flows", "sum"), total_bytes=("total_bytes", "sum"), total_packets=("total_packets", "sum"))
        .sort_values(["flows", "total_bytes"], ascending=False)
        .head(10)
        .to_dict(orient="records")
    )
    by_file = data_exfil.groupby("source_file").size().to_dict() if not data_exfil.empty else {}
    ports_protocols = data_exfil.groupby(["protocol", "dst_port"]).size().sort_values(ascending=False).head(10).to_dict() if not data_exfil.empty else {}
    ports_protocols = [{"protocol": key[0], "dst_port": int(key[1]), "flows": int(value)} for key, value in ports_protocols.items()]
    summary = {
        "status": "ok",
        "files": files,
        "dataExfiltrationAppearsIn": sorted([name for name, count in by_file.items() if count > 0]),
        "appearsInTcpComplete": bool(by_file.get("tcp_complete", 0) > 0),
        "appearsInTcpNocomplete": bool(by_file.get("tcp_nocomplete", 0) > 0),
        "appearsInUdpComplete": bool(by_file.get("udp_complete", 0) > 0),
        "dataExfiltration": summarize_raw_subset(data_exfil),
        "dataExfiltrationByFile": {str(k): int(v) for k, v in by_file.items()},
        "topDataExfiltrationPairs": clean_json(top_pairs),
        "portsProtocols": ports_protocols,
        "officialDnstealWindow": {
            "start": str(official_start),
            "end": str(official_end),
            "flowsInsideWindow": int(len(in_official)),
            "flowsBeforeWindow": int(len(before_official)),
            "flowsAfterWindow": int(len(after_official)),
            "hasInconsistency": bool(len(before_official) > 0 or len(after_official) > 0),
        },
        "trainingWindowAudit": {
            "trainStart": str(train_start),
            "trainEnd": str(train_end),
            "dataExfiltrationFlowsInsideTrainRange": int(len(in_train)),
            "warning": "data_exfiltration_aparece_en_rango_train_y_debe_quedar_fuera_por_limpieza_ground_truth" if len(in_train) else None,
        },
        "benignDns": summarize_raw_subset(benign_dns),
        "dataExfiltrationWindowStats": raw_window_stats(data_exfil),
        "benignDnsWindowStats": raw_window_stats(benign_dns),
        "comparisonConclusion": (
            "data_exfiltration_es_udp_53_y_presenta_patrones_netflow_cercanos_a_dns_benigno"
            if not data_exfil.empty and not benign_dns.empty
            else "comparacion_dns_no_disponible"
        ),
        "artifacts": {"json": str(output_json), "csv": str(output_csv)},
        "validation": "RAW DNS DNSTEAL ANALYSIS OK",
    }
    summary = clean_json(summary)
    output_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


def write_error_analysis(scores: pd.DataFrame, false_positives_csv: Path, false_negatives_csv: Path, summary_json: Path) -> dict:
    fp = scores[(scores["isAnomaly"].astype(bool)) & (~scores["ground_truth_anomaly"].astype(bool))].copy()
    fn = scores[(~scores["isAnomaly"].astype(bool)) & (scores["ground_truth_anomaly"].astype(bool))].copy()
    base_columns = [
        "window_id",
        "window_start",
        "src_ip",
        "dst_ip",
        "dst_port",
        "protocol",
        "serviceId",
        "total_bytes",
        "total_packets",
        "flows",
        "anomalyScore",
        "anomalyThreshold",
        "isAnomaly",
        "ground_truth_anomaly",
        "label_summary",
    ]
    fp["possible_reason"] = fp.apply(false_positive_reason, axis=1) if not fp.empty else []
    fn["possible_reason"] = fn.apply(false_negative_reason, axis=1) if not fn.empty else []
    if "serviceId" in fp.columns:
        fp["service_id"] = fp["serviceId"]
    if "serviceId" in fn.columns:
        fn["service_id"] = fn["serviceId"]
    fp_out = fp.rename(columns={"anomalyScore": "anomaly_score", "anomalyThreshold": "threshold", "isAnomaly": "predicted_anomaly"})
    fn_out = fn.rename(columns={"anomalyScore": "anomaly_score", "anomalyThreshold": "threshold", "isAnomaly": "predicted_anomaly", "attack_phase": "attack_phase"})
    fp_columns = [c for c in ["window_id", "window_start", "src_ip", "dst_ip", "dst_port", "protocol", "service_id", "total_bytes", "total_packets", "flows", "anomaly_score", "threshold", "predicted_anomaly", "ground_truth_anomaly", "label_summary", "possible_reason"] if c in fp_out.columns]
    fn_columns = [c for c in ["window_id", "window_start", "src_ip", "dst_ip", "dst_port", "protocol", "service_id", "total_bytes", "total_packets", "flows", "anomaly_score", "threshold", "predicted_anomaly", "ground_truth_anomaly", "attack_phase", "label_summary", "possible_reason"] if c in fn_out.columns]
    fp_out[fp_columns].to_csv(false_positives_csv, index=False)
    fn_out[fn_columns].to_csv(false_negatives_csv, index=False)
    summary = {
        "falsePositives": {
            "total": int(len(fp)),
            "topSrcIp": top_counts(fp, "src_ip"),
            "topDstIp": top_counts(fp, "dst_ip"),
            "topServices": top_counts(fp, "serviceId"),
            "topDstPorts": top_counts(fp, "dst_port"),
            "topWindows": top_counts(fp, "window_id"),
            "meanAnomalyScore": float(fp["anomalyScore"].mean()) if len(fp) else 0.0,
            "maxAnomalyScore": float(fp["anomalyScore"].max()) if len(fp) else 0.0,
            "possibleCommonCauses": top_counts(fp, "possible_reason", limit=5),
        },
        "falseNegatives": {
            "total": int(len(fn)),
            "topSrcIp": top_counts(fn, "src_ip"),
            "topDstIp": top_counts(fn, "dst_ip"),
            "topServices": top_counts(fn, "serviceId"),
            "falseNegativesByAttackPhase": top_counts(fn, "attack_phase"),
            "meanAnomalyScore": float(fn["anomalyScore"].mean()) if len(fn) else 0.0,
            "maxAnomalyScore": float(fn["anomalyScore"].max()) if len(fn) else 0.0,
            "possibleCommonCauses": top_counts(fn, "possible_reason", limit=5),
        },
        "artifacts": {
            "falsePositivesCsv": str(false_positives_csv),
            "falseNegativesCsv": str(false_negatives_csv),
        },
        "validation": "ERROR ANALYSIS OK",
    }
    summary = clean_json(summary)
    summary_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


def write_fold_report(summary: dict, period_results: dict, phase_summary: dict, error_summary: dict, comparison: dict, dns_summary: dict, raw_dns_summary: dict | None = None) -> dict:
    report_dir = ROOT / "data" / "reports" / "final_report"
    report_dir.mkdir(parents=True, exist_ok=True)
    fold_id = str(summary.get("foldId") or "fold").lower()
    md_path = report_dir / f"{fold_id}_report.md"
    html_path = report_dir / f"{fold_id}_report.html"
    metrics = summary["metrics"]
    phase_rows = phase_summary.get("lowestRecallPhases", [])
    day17 = period_results.get("attack_day_17", {})
    day18 = period_results.get("attack_day_18", {})
    dnsteal = dns_summary.get("dnsteal", {})
    md = [
        f"# {summary.get('foldId', 'Fold')} - Validacion temporal",
        "",
        "Este informe experimental evalua `pyg_gnn_v2_netflow` con una separacion temporal de entrenamiento/test. No sustituye al modelo activo ni importa scores a Neo4j.",
        "",
        "## Configuracion",
        f"- Train: {summary.get('trainPeriodStart')} -> {summary.get('trainPeriodEnd')}",
        f"- Test: {summary.get('testPeriodStart')} -> {summary.get('testPeriodEnd')}",
        f"- IP excluida del entrenamiento: {', '.join(summary.get('excludedIpsFromTrain', []))}",
        f"- Threshold: {summary.get('threshold'):.6f} percentil {summary.get('thresholdPercentile')}",
        "",
        "## Metricas del test",
        f"- Precision: {metrics.get('precision'):.4f}",
        f"- Recall: {metrics.get('recall'):.4f}",
        f"- F1-score: {metrics.get('f1_score'):.4f}",
        f"- PR-AUC: {metrics.get('pr_auc'):.4f}" if metrics.get("pr_auc") is not None else "- PR-AUC: no disponible",
        f"- ROC-AUC: {metrics.get('roc_auc'):.4f}" if metrics.get("roc_auc") is not None else "- ROC-AUC: no disponible",
        f"- Matriz: TP={metrics.get('true_positives')} FP={metrics.get('false_positives')} TN={metrics.get('true_negatives')} FN={metrics.get('false_negatives')}",
        "",
        "## Metricas por bloque",
        f"- Dia 17: precision={day17.get('precision')} recall={day17.get('recall')} F1={day17.get('f1_score')}",
        f"- Dia 18: precision={day18.get('precision')} recall={day18.get('recall')} F1={day18.get('f1_score')}",
        "",
        "## Analisis DNS / dnsteal",
        f"- Relaciones dnsteal: {dnsteal.get('totalRelations')}",
        f"- Detectadas: {dnsteal.get('detectedRelations')}",
        f"- No detectadas: {dnsteal.get('missedRelations')}",
        f"- Recall dnsteal: {dnsteal.get('recall')}",
        f"- Score medio dnsteal: {dnsteal.get('scoreStats', {}).get('mean')}",
        f"- Score maximo dnsteal: {dnsteal.get('scoreStats', {}).get('max')}",
        f"- Score medio DNS benigno: {dns_summary.get('benignDnsScoreStats', {}).get('mean')}",
        "",
        "## Analisis raw DNS / data exfiltration",
        f"- CSV donde aparece data exfiltration: {', '.join((raw_dns_summary or {}).get('dataExfiltrationAppearsIn', [])) if raw_dns_summary else 'no disponible'}",
        f"- Flujos data exfiltration raw: {(raw_dns_summary or {}).get('dataExfiltration', {}).get('flows')}",
        f"- Rango raw: {(raw_dns_summary or {}).get('dataExfiltration', {}).get('minTimestamp')} -> {(raw_dns_summary or {}).get('dataExfiltration', {}).get('maxTimestamp')}",
        f"- Flujos fuera de ventana oficial dnsteal: {((raw_dns_summary or {}).get('officialDnstealWindow', {}).get('flowsBeforeWindow') or 0) + ((raw_dns_summary or {}).get('officialDnstealWindow', {}).get('flowsAfterWindow') or 0)}",
        f"- Warning train: {(raw_dns_summary or {}).get('trainingWindowAudit', {}).get('warning')}",
        "",
        "## Comparacion con pipeline actual",
        f"- Pipeline actual 2 dias: F1={comparison.get('baselineCurrent', {}).get('f1_score')}, recall={comparison.get('baselineCurrent', {}).get('recall')}",
        f"- Fold 1: F1={comparison.get('fold1', {}).get('f1_score')}, recall={comparison.get('fold1', {}).get('recall')}, dnsteal={comparison.get('fold1', {}).get('dnstealRecall')}",
        f"- Fold 2: F1={comparison.get('fold2', {}).get('f1_score')}, recall={comparison.get('fold2', {}).get('recall')}, dnsteal={comparison.get('fold2', {}).get('dnstealRecall')}",
        "",
        "## Errores",
        f"- Falsos positivos: {error_summary.get('falsePositives', {}).get('total')}",
        f"- Falsos negativos: {error_summary.get('falseNegatives', {}).get('total')}",
        "",
        "## Fases con menor recall",
    ]
    for row in phase_rows:
        md.append(f"- {row.get('attack_phase')}: recall={row.get('recall')} positivos={row.get('ground_truth_relation_windows')}")
    md_path.write_text("\n".join(md) + "\n", encoding="utf-8")
    html_body = f"<h1>{html.escape(str(summary.get('foldId', 'Fold')))} - Validacion temporal</h1>" + "".join(f"<p>{html.escape(line)}</p>" for line in md[2:] if line)
    html_path.write_text(
        f"<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(str(summary.get('foldId', 'Fold')))}</title>"
        "<style>body{font-family:Arial,sans-serif;max-width:1100px;margin:32px auto;background:#111;color:#eee}p{line-height:1.45}code{color:#9bd}</style>"
        f"</head><body>{html_body}</body></html>",
        encoding="utf-8",
    )
    return {"foldReportMarkdown": str(md_path), "foldReportHtml": str(html_path)}


def phase_recall_value(phase_summary: dict, phase: str) -> float | None:
    for row in phase_summary.get("lowestRecallPhases", []):
        if row.get("attack_phase") == phase:
            return row.get("recall")
    return None


def load_previous_fold_result(fold_dir_name: str) -> dict:
    summary_path = MODEL_DIR / "folds" / fold_dir_name / "training_summary.json"
    if not summary_path.exists():
        return {}
    try:
        previous = json.loads(summary_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    phase_rows = previous.get("metrics", {}).get("phaseRecall", [])
    dnsteal_recall = None
    for row in phase_rows:
        if row.get("attack_phase") == "dnsteal":
            dnsteal_recall = row.get("recall")
            break
    return {
        "description": previous.get("foldId"),
        "precision": previous.get("precision"),
        "recall": previous.get("recall"),
        "f1_score": previous.get("f1_score"),
        "pr_auc": previous.get("pr_auc"),
        "roc_auc": previous.get("roc_auc"),
        "anomalies": previous.get("anomalyRows"),
        "dnstealRecall": dnsteal_recall,
        "day18Recall": previous.get("periodMetrics", {}).get("attack_day_18", {}).get("recall"),
        "confusionMatrix": previous.get("confusionMatrix"),
    }


def build_fold_comparison(metrics: dict, summary: dict, dns_summary: dict, phase_summary: dict, period_results: dict) -> dict:
    baseline_path = DATA_DIR / "gnn_metrics.json"
    baseline = {}
    if baseline_path.exists():
        try:
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            baseline = {}
    current_fold_id = str(summary.get("foldId") or "fold").lower().replace("_", "")
    current = {
        "description": f"{summary.get('foldId')} con test temporal posterior",
        "train_days": summary.get("trainPeriodDays"),
        "test_start": summary.get("testPeriodStart"),
        "test_end": summary.get("testPeriodEnd"),
        "precision": metrics.get("precision"),
        "recall": metrics.get("recall"),
        "f1_score": metrics.get("f1_score"),
        "pr_auc": metrics.get("pr_auc"),
        "roc_auc": metrics.get("roc_auc"),
        "anomalies": metrics.get("anomaly_rows"),
        "dnstealRecall": dns_summary.get("dnsteal", {}).get("recall"),
        "day18Recall": period_results.get("attack_day_18", {}).get("recall"),
        "confusionMatrix": {
            "true_positives": metrics.get("true_positives"),
            "false_positives": metrics.get("false_positives"),
            "true_negatives": metrics.get("true_negatives"),
            "false_negatives": metrics.get("false_negatives"),
        },
    }
    comparison = {
        "baselineCurrent": {
            "description": "Pipeline v2 actual con entrenamiento de 2 dias",
            "train_days": 2,
            "precision": baseline.get("precision"),
            "recall": baseline.get("recall"),
            "f1_score": baseline.get("f1_score"),
            "pr_auc": baseline.get("pr_auc"),
            "roc_auc": baseline.get("roc_auc"),
            "anomalies": baseline.get("anomaly_rows"),
        },
        "fold1": load_previous_fold_result("fold_01_short_train"),
        "fold2": load_previous_fold_result("fold_02_base_train"),
        "interpretation": [
            "Si el fold actual mejora dnsteal respecto a folds previos, el contexto normal adicional ayuda a distinguir DNS malicioso.",
            "Si dnsteal sigue sin mejorar, el problema probablemente es similitud con DNS benigno o bajo error de reconstruccion con features NetFlow actuales.",
            "Si se reducen falsos positivos benignos, el mayor contexto estabiliza el comportamiento normal.",
            "Si se mantiene recall alto en dia 18, el ataque principal queda bien separado con la arquitectura actual.",
        ],
    }
    comparison[current_fold_id] = current
    return comparison


def train_and_score(args: argparse.Namespace) -> dict:
    start_time = time.time()
    set_seed()
    data_dir, model_dir, is_experimental_fold = resolve_output_dirs(getattr(args, "output_subdir", None))
    data_dir.mkdir(parents=True, exist_ok=True)
    model_dir.mkdir(parents=True, exist_ok=True)
    errors_dir = data_dir / "errors"
    errors_dir.mkdir(parents=True, exist_ok=True)
    pyg_data_path = data_dir / "pyg_data.pt"
    node_mapping_json = data_dir / "node_mapping.json"
    edge_mapping_csv = data_dir / "edge_mapping.csv"
    train_edges_csv = data_dir / "train_edges.csv"
    inference_edges_csv = data_dir / "inference_edges.csv"
    test_edges_csv = data_dir / "test_edges.csv"
    scores_csv = data_dir / ("gnn_scores_test.csv" if is_experimental_fold else "gnn_scores.csv")
    scores_all_csv = data_dir / "gnn_scores_all.csv"
    scores_by_flow_csv = data_dir / ("gnn_scores_by_flow_test.csv" if is_experimental_fold else "gnn_scores_by_flow.csv")
    eval_rel_window_csv = data_dir / ("gnn_evaluation_test_relation_window.csv" if is_experimental_fold else "gnn_evaluation_relation_window.csv")
    eval_flow_level_csv = data_dir / ("gnn_evaluation_flow_level_test.csv" if is_experimental_fold else "gnn_evaluation_flow_level.csv")
    metrics_json = data_dir / ("gnn_metrics_test.json" if is_experimental_fold else "gnn_metrics.json")
    threshold_sweep_json = data_dir / "threshold_sweep.json"
    leakage_audit_json = data_dir / "leakage_audit.json"
    fold_config_json = data_dir / "fold_config.json"
    data_model_config_json = data_dir / "model_config.json"
    data_feature_config_json = data_dir / "feature_config.json"
    data_training_summary_json = data_dir / "training_summary.json"
    data_training_metrics_json = data_dir / "training_metrics.json"
    phase_recall_csv = data_dir / "phase_recall.csv"
    phase_recall_summary_json = data_dir / "phase_recall_summary.json"
    dns_detection_summary_json = data_dir / "dns_detection_summary.json"
    dns_score_distribution_csv = data_dir / "dns_score_distribution.csv"
    raw_dns_dnsteal_analysis_json = data_dir / "raw_dns_dnsteal_analysis.json"
    raw_dns_dnsteal_analysis_csv = data_dir / "raw_dns_dnsteal_analysis.csv"
    error_analysis_summary_json = data_dir / "error_analysis_summary.json"
    error_analysis_summary_in_errors_json = errors_dir / "error_analysis_summary.json"
    false_positives_csv = errors_dir / "false_positives.csv"
    false_negatives_csv = errors_dir / "false_negatives.csv"
    fold_comparison_summary_json = data_dir / "fold_comparison_summary.json"
    model_pt = model_dir / "model.pt"
    model_config_json = model_dir / "model_config.json"
    feature_config_json = model_dir / "feature_config.json"
    training_summary_json = model_dir / "training_summary.json"
    training_metrics_json = model_dir / "training_metrics.json"
    validation_path = Path(args.validation_csv)
    if not validation_path.is_absolute():
        validation_path = ROOT / validation_path
    netflow, validation = load_inputs(validation_path)
    relation_edges = build_relation_windows(netflow)
    rel_truth, flow_truth = build_ground_truth(netflow, validation)
    relation_edges = relation_edges.merge(
        rel_truth[["validationJoinKey", "ground_truth_anomaly"]],
        on="validationJoinKey",
        how="left",
    )
    relation_edges["ground_truth_anomaly_for_train_cleaning"] = relation_edges["ground_truth_anomaly"].fillna(False).astype(bool)
    relation_edges = relation_edges.drop(columns=["ground_truth_anomaly"])

    train_start = pd.Timestamp(args.train_start)
    train_end = pd.Timestamp(args.train_end)
    test_start = parse_time(getattr(args, "test_start", None))
    test_end = parse_time(getattr(args, "test_end", None))
    excluded_ips = set(args.exclude_ip or [])
    raw_dns_summary = analyze_raw_dns_dnsteal(train_start, train_end, raw_dns_dnsteal_analysis_json, raw_dns_dnsteal_analysis_csv)
    train_period_mask_all = (relation_edges["first_seen"] >= train_start) & (relation_edges["last_seen"] <= train_end)
    ip_excluded_rel = pd.Series(False, index=relation_edges.index)
    if excluded_ips:
        ip_excluded_rel = relation_edges["src_ip"].isin(excluded_ips) | relation_edges["dst_ip"].isin(excluded_ips)
    gt_excluded_rel = relation_edges["ground_truth_anomaly_for_train_cleaning"].astype(bool)
    flow_time = flow_truth["start_time"] if "start_time" in flow_truth.columns else flow_truth["window_start"]
    flow_train_mask = (flow_time >= train_start) & (flow_time <= train_end)
    flow_ip_excluded = pd.Series(False, index=flow_truth.index)
    if excluded_ips:
        flow_ip_excluded = flow_truth["src_ip"].isin(excluded_ips) | flow_truth["dst_ip"].isin(excluded_ips)
    flow_gt_excluded = flow_truth["ground_truth_anomaly"].astype(bool)
    flow_phase = flow_truth["attack_phase"].fillna("").astype(str).str.lower()
    train_cleaning_audit = {
        "candidateRelationWindowsInTrainPeriod": int(train_period_mask_all.sum()),
        "candidateFlowsInTrainPeriod": int(flow_train_mask.sum()),
        "relationWindowsRemovedByExcludedIp": int((train_period_mask_all & ip_excluded_rel).sum()),
        "relationWindowsRemovedByGroundTruthCleaning": int((train_period_mask_all & gt_excluded_rel).sum()),
        "flowsRemovedByExcludedIp": int((flow_train_mask & flow_ip_excluded).sum()),
        "flowsRemovedByGroundTruthCleaning": int((flow_train_mask & flow_gt_excluded).sum()),
        "dataExfiltrationRelationWindowsInsideTrainBeforeCleaning": int((train_period_mask_all & relation_edges["validationJoinKey"].isin(set(flow_truth.loc[flow_train_mask & flow_phase.str.contains("dnsteal", regex=False), "validationJoinKey"]))).sum()),
        "dataExfiltrationFlowsInsideTrainBeforeCleaning": int((flow_train_mask & flow_phase.str.contains("dnsteal", regex=False)).sum()),
        "warning": raw_dns_summary.get("trainingWindowAudit", {}).get("warning"),
        "validation": "TRAIN CLEANING AUDIT OK",
    }
    train_mask = (relation_edges["first_seen"] >= train_start) & (relation_edges["last_seen"] <= train_end)
    if excluded_ips:
        train_mask &= ~relation_edges["src_ip"].isin(excluded_ips) & ~relation_edges["dst_ip"].isin(excluded_ips)
    train_mask &= ~relation_edges["ground_truth_anomaly_for_train_cleaning"].astype(bool)
    if test_start is not None and test_end is not None:
        test_mask = (relation_edges["last_seen"] >= test_start) & (relation_edges["first_seen"] <= test_end)
    else:
        test_mask = pd.Series(True, index=relation_edges.index)
    train_edges = relation_edges.loc[train_mask].copy().reset_index(drop=True)
    test_edges = relation_edges.loc[test_mask].copy().reset_index(drop=True)
    if len(train_edges) < 10:
        raise RuntimeError("No hay suficientes aristas de entrenamiento para entrenar pyg_gnn_v2_netflow.")
    if len(test_edges) < 1:
        raise RuntimeError("No hay aristas de test para evaluar el fold temporal.")

    node_mapping, node_features = build_node_mapping(relation_edges, train_edges)
    relation_edges["src_node"] = ("device:" + relation_edges["src_ip"].astype(str)).map(node_mapping)
    relation_edges["dst_node"] = ("service:" + relation_edges["serviceId"].astype(str)).map(node_mapping)
    train_edges = relation_edges.loc[train_mask].copy().reset_index(drop=True)

    raw_node_features = node_features[NODE_FEATURE_COLUMNS].to_numpy(dtype=np.float32)
    scaled_node_features, node_mean, node_std = standardize(raw_node_features)
    raw_edge_features = build_edge_features(relation_edges)
    train_edge_features_raw = raw_edge_features[train_mask.to_numpy()]
    scaled_train_fit, edge_mean, edge_std = standardize(train_edge_features_raw)
    scaled_edge_features = ((raw_edge_features - edge_mean) / edge_std).astype(np.float32)

    train_positions = np.flatnonzero(train_mask.to_numpy())
    rng = np.random.default_rng(SEED)
    rng.shuffle(train_positions)
    val_count = max(1, int(len(train_positions) * 0.2))
    val_positions = np.sort(train_positions[:val_count])
    score_train_positions = np.sort(train_positions[val_count:])
    if len(score_train_positions) == 0:
        score_train_positions = np.sort(train_positions)
        val_positions = np.sort(train_positions[:1])

    src_all = relation_edges["src_node"].to_numpy(dtype=np.int64)
    dst_all = relation_edges["dst_node"].to_numpy(dtype=np.int64)
    train_src = src_all[train_positions]
    train_dst = dst_all[train_positions]
    message_edge_index_np = np.concatenate(
        [
            np.vstack([train_src, train_dst]),
            np.vstack([train_dst, train_src]),
        ],
        axis=1,
    )
    message_edge_attr_np = np.concatenate([scaled_edge_features[train_positions], scaled_edge_features[train_positions]], axis=0)

    data = Data(
        x=torch.tensor(scaled_node_features, dtype=torch.float32),
        edge_index=torch.tensor(message_edge_index_np, dtype=torch.long),
        edge_attr=torch.tensor(message_edge_attr_np, dtype=torch.float32),
        train_score_edge_index=torch.tensor(np.vstack([src_all[score_train_positions], dst_all[score_train_positions]]), dtype=torch.long),
        train_score_edge_attr=torch.tensor(scaled_edge_features[score_train_positions], dtype=torch.float32),
        val_score_edge_index=torch.tensor(np.vstack([src_all[val_positions], dst_all[val_positions]]), dtype=torch.long),
        val_score_edge_attr=torch.tensor(scaled_edge_features[val_positions], dtype=torch.float32),
        inference_score_edge_index=torch.tensor(np.vstack([src_all, dst_all]), dtype=torch.long),
        inference_score_edge_attr=torch.tensor(scaled_edge_features, dtype=torch.float32),
    )

    conv_type, uses_edge_attr = select_conv_type()
    config = {
        "modelType": args.model_type,
        "architecture": "edge_aware_graph_autoencoder_netflow",
        "convType": conv_type,
        "hidden_dim": args.hidden_dim,
        "embedding_dim": args.embedding_dim,
        "decoder_hidden_dim": args.decoder_hidden_dim,
        "dropout": args.dropout,
        "learning_rate": args.learning_rate,
        "epochs": args.epochs,
        "patience": args.patience,
        "threshold_method": args.threshold_method,
        "threshold_percentile": args.threshold_percentile,
        "runId": getattr(args, "run_id", None),
        "foldId": getattr(args, "fold_id", None),
        "trainPeriodStart": args.train_start,
        "trainPeriodEnd": args.train_end,
        "testPeriodStart": getattr(args, "test_start", None),
        "testPeriodEnd": getattr(args, "test_end", None),
        "outputSubdir": getattr(args, "output_subdir", None),
        "importToNeo4j": bool(getattr(args, "import_to_neo4j", False)),
        "updateActiveModel": bool(getattr(args, "update_active_model", False)),
        "excludedIpsFromTrain": sorted(excluded_ips),
        "groundTruthUsedForTrainingCleaningOnly": True,
        "usesPytorchGeometric": True,
        "usesMessagePassing": True,
        "usesEdgeIndex": True,
        "usesEdgeAttr": True,
        "usesEdgeAttrInMessagePassing": uses_edge_attr,
    }
    model = EdgeAwareGraphAutoencoder(
        node_dim=int(data.x.shape[1]),
        edge_dim=int(data.train_score_edge_attr.shape[1]),
        hidden_dim=args.hidden_dim,
        embedding_dim=args.embedding_dim,
        decoder_hidden_dim=args.decoder_hidden_dim,
        dropout=args.dropout,
        conv_type=conv_type,
    )
    optimizer = torch.optim.Adam(model.parameters(), lr=args.learning_rate, weight_decay=1e-5)
    criterion = nn.SmoothL1Loss()
    best_state = None
    best_val = math.inf
    patience_left = args.patience
    train_losses: list[float] = []
    val_losses: list[float] = []
    best_epoch = 0
    for epoch in range(1, args.epochs + 1):
        model.train()
        optimizer.zero_grad()
        pred = model(data.x, data.edge_index, data.edge_attr, data.train_score_edge_index)
        loss = criterion(pred, data.train_score_edge_attr)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 5.0)
        optimizer.step()
        model.eval()
        with torch.no_grad():
            val_pred = model(data.x, data.edge_index, data.edge_attr, data.val_score_edge_index)
            val_loss = criterion(val_pred, data.val_score_edge_attr)
        train_loss = float(loss.item())
        valid_loss = float(val_loss.item())
        train_losses.append(train_loss)
        val_losses.append(valid_loss)
        if valid_loss < best_val:
            best_val = valid_loss
            best_epoch = epoch
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
            patience_left = args.patience
        else:
            patience_left -= 1
        if epoch % 5 == 0 or epoch == 1:
            print(f"epoch={epoch} train_loss={train_loss:.6f} val_loss={valid_loss:.6f}")
        if patience_left <= 0:
            break
    if best_state:
        model.load_state_dict(best_state)

    train_errors = reconstruction_errors(model, data, data.train_score_edge_index, data.train_score_edge_attr)
    inference_errors = reconstruction_errors(model, data, data.inference_score_edge_index, data.inference_score_edge_attr)
    threshold = float(np.percentile(train_errors, args.threshold_percentile))
    threshold = threshold if threshold > 0 else float(np.max(train_errors) or 1.0)
    anomaly_scores = inference_errors / threshold
    is_anomaly = inference_errors >= threshold

    scores_df = relation_edges.copy()
    scores_df["reconstructionError"] = inference_errors
    scores_df["anomalyScore"] = anomaly_scores
    scores_df["isAnomaly"] = is_anomaly
    scores_df["anomalyThreshold"] = threshold
    scores_df["thresholdPercentile"] = args.threshold_percentile
    scores_df["scorePercentile"] = pd.Series(inference_errors).rank(pct=True).to_numpy() * 100.0
    run_id = getattr(args, "run_id", None) or f"{args.model_type}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    scores_df["gnnModelType"] = args.model_type
    scores_df["gnnModelRunId"] = run_id
    scores_df["evaluatedAt"] = datetime.now(timezone.utc).isoformat()
    scores_df = scores_df.merge(rel_truth, on="validationJoinKey", how="left")
    scores_df["ground_truth_anomaly"] = scores_df["ground_truth_anomaly"].fillna(False).astype(bool)
    scores_df["malicious_flows_eval"] = scores_df["malicious_flows_eval"].fillna(0).astype(int)
    scores_df["attacker_flows_eval"] = scores_df["attacker_flows_eval"].fillna(0).astype(int)
    for text_col in ["label_summary", "attack_phase"]:
        if text_col not in scores_df.columns:
            scores_df[text_col] = ""
        scores_df[text_col] = scores_df[text_col].fillna("")

    eval_scores_df = scores_df.loc[test_mask.to_numpy()].copy().reset_index(drop=True)
    eval_errors = eval_scores_df["reconstructionError"].to_numpy(dtype=np.float64)
    y_true = eval_scores_df["ground_truth_anomaly"].to_numpy(dtype=bool)
    y_pred = eval_scores_df["isAnomaly"].to_numpy(dtype=bool)
    metrics = metrics_from_predictions(y_true, y_pred, eval_errors)
    metrics.update(
        {
            "anomaly_threshold": threshold,
            "threshold_percentile": args.threshold_percentile,
            "anomaly_rate": float(y_pred.mean()),
            "anomaly_rows": int(y_pred.sum()),
            "anomalies_detected": int(y_pred.sum()),
            "scored_relation_windows": int(len(eval_scores_df)),
            "train_edges": int(len(score_train_positions)),
            "val_edges": int(len(val_positions)),
            "test_edges": int(len(test_edges)),
            "message_edges": int(data.edge_index.shape[1]),
            "train_windows": int(train_edges["window_id"].nunique()),
            "test_windows": int(test_edges["window_id"].nunique()),
            "inference_windows": int(test_edges["window_id"].nunique()),
        }
    )

    sweep_rows = []
    eval_phase_text = eval_scores_df["attack_phase"].fillna("").astype(str).str.lower()
    eval_protocol = eval_scores_df["protocol"].fillna("").astype(str).str.lower()
    eval_dns_mask = (eval_scores_df["dst_port"].astype(int) == 53) & (eval_protocol == "udp")
    eval_dnsteal_mask = eval_phase_text.str.contains("dnsteal", regex=False) & eval_scores_df["ground_truth_anomaly"].astype(bool)
    eval_benign_dns_mask = eval_dns_mask & ~eval_scores_df["ground_truth_anomaly"].astype(bool)
    for percentile in [95.0, 97.0, 98.0, 99.0, 99.5]:
        sweep_threshold = float(np.percentile(train_errors, percentile))
        sweep_pred = eval_errors >= sweep_threshold
        row = {"threshold_percentile": percentile, "threshold": sweep_threshold, "post_hoc_threshold_sweep_not_used_for_active_model": True}
        row.update(metrics_from_predictions(y_true, sweep_pred, eval_errors))
        row["anomaly_rate"] = float(sweep_pred.mean())
        row["anomaly_rows"] = int(sweep_pred.sum())
        row["dnsteal_recall"] = float(sweep_pred[eval_dnsteal_mask.to_numpy()].sum() / eval_dnsteal_mask.sum()) if int(eval_dnsteal_mask.sum()) else None
        row["dnsteal_detected"] = int(sweep_pred[eval_dnsteal_mask.to_numpy()].sum()) if int(eval_dnsteal_mask.sum()) else 0
        row["dnsteal_total"] = int(eval_dnsteal_mask.sum())
        row["benign_dns_false_positives"] = int(sweep_pred[eval_benign_dns_mask.to_numpy()].sum()) if int(eval_benign_dns_mask.sum()) else 0
        row["benign_dns_total"] = int(eval_benign_dns_mask.sum())
        row["diagnostic_recommendation_not_active"] = "usar_solo_como_diagnostico_no_como_threshold_activo"
        sweep_rows.append(row)

    flow_eval_truth = flow_truth[flow_truth["validationJoinKey"].isin(set(eval_scores_df["validationJoinKey"]))].copy()
    flow_scores = flow_eval_truth.merge(
        eval_scores_df[["validationJoinKey", "reconstructionError", "anomalyScore", "isAnomaly", "anomalyThreshold", "gnnModelType", "gnnModelRunId"]],
        on="validationJoinKey",
        how="left",
    )
    flow_scores["ground_truth_anomaly"] = flow_scores["ground_truth_anomaly"].fillna(False).astype(bool)
    flow_metrics = metrics_from_predictions(
        flow_scores["ground_truth_anomaly"].to_numpy(dtype=bool),
        flow_scores["isAnomaly"].fillna(False).to_numpy(dtype=bool),
        flow_scores["reconstructionError"].fillna(0.0).to_numpy(dtype=np.float64),
    )
    metrics["flow_level"] = flow_metrics
    metrics["scored_flows"] = int(len(flow_scores))
    period_results = period_metrics(eval_scores_df)
    phase_table, phase_summary = phase_recall(eval_scores_df)
    phase_table.to_csv(phase_recall_csv, index=False)
    phase_recall_summary_json.write_text(json.dumps(clean_json(phase_summary), indent=2, ensure_ascii=False), encoding="utf-8")
    error_summary = write_error_analysis(eval_scores_df, false_positives_csv, false_negatives_csv, error_analysis_summary_json)
    error_analysis_summary_in_errors_json.write_text(json.dumps(clean_json(error_summary), indent=2, ensure_ascii=False), encoding="utf-8")
    dns_summary = build_dns_detection_summary(eval_scores_df)
    dns_distribution = build_dns_score_distribution(eval_scores_df)
    dns_distribution.to_csv(dns_score_distribution_csv, index=False)
    dns_detection_summary_json.write_text(json.dumps(dns_summary, indent=2, ensure_ascii=False), encoding="utf-8")
    metrics["periods"] = period_results
    metrics["phaseRecall"] = phase_table.to_dict(orient="records")
    metrics["errorAnalysis"] = error_summary
    metrics["dnsDetection"] = dns_summary
    metrics["trainCleaningAudit"] = train_cleaning_audit
    metrics["rawDnsDnstealAnalysis"] = raw_dns_summary

    output_columns = [
        "edgeId",
        "windowId",
        "window_start",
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
        "anomalyThreshold",
        "scorePercentile",
        "gnnModelType",
        "gnnModelRunId",
        "evaluatedAt",
        "validationJoinKey",
        "ground_truth_anomaly",
        "malicious_flows_eval",
        "attacker_flows_eval",
        "label_summary",
        "attack_phase",
    ]
    output_scores_all = scores_df.rename(
        columns={
            "edge_id": "edgeId",
            "window_id": "windowId",
            "src_ip": "srcIp",
            "dst_ip": "dstIp",
            "dst_port": "dstPort",
            "protocol": "proto",
            "total_bytes": "totalBytes",
            "total_packets": "totalPackets",
        }
    )
    output_scores_eval = eval_scores_df.rename(
        columns={
            "edge_id": "edgeId",
            "window_id": "windowId",
            "src_ip": "srcIp",
            "dst_ip": "dstIp",
            "dst_port": "dstPort",
            "protocol": "proto",
            "total_bytes": "totalBytes",
            "total_packets": "totalPackets",
        }
    )
    output_scores_eval[output_columns].to_csv(scores_csv, index=False)
    if is_experimental_fold:
        output_scores_all[output_columns].to_csv(scores_all_csv, index=False)
    flow_scores.to_csv(scores_by_flow_csv, index=False)
    output_scores_eval.to_csv(eval_rel_window_csv, index=False)
    flow_scores.to_csv(eval_flow_level_csv, index=False)
    train_edges.to_csv(train_edges_csv, index=False)
    test_edges.to_csv(test_edges_csv, index=False)
    relation_edges.to_csv(inference_edges_csv, index=False)
    pd.DataFrame({"node_id": list(node_mapping.keys()), "node_index": list(node_mapping.values())}).to_json(node_mapping_json, orient="records", indent=2)
    relation_edges[["edge_id", "validationJoinKey", "src_ip", "serviceId", "window_id", "src_node", "dst_node"]].to_csv(edge_mapping_csv, index=False)

    torch.save(data, pyg_data_path)
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "model_config": config,
            "node_scaler": {"mean": node_mean.tolist(), "std": node_std.tolist()},
            "edge_scaler": {"mean": edge_mean.tolist(), "std": edge_std.tolist()},
            "node_feature_columns": NODE_FEATURE_COLUMNS,
            "edge_feature_columns": EDGE_FEATURE_COLUMNS,
        },
        model_pt,
    )

    leakage_audit = {
        "status": "ok",
        "forbiddenColumnsDetected": [],
        "forbiddenFeaturesDetected": detect_forbidden(NODE_FEATURE_COLUMNS + EDGE_FEATURE_COLUMNS),
        "validationCsvUsedOnlyForEvaluation": True,
        "groundTruthUsedForTrainingCleaningOnly": True,
        "trainCleaningAudit": train_cleaning_audit,
        "result": "OK" if not detect_forbidden(NODE_FEATURE_COLUMNS + EDGE_FEATURE_COLUMNS) else "FAIL",
    }
    leakage_audit_json.write_text(json.dumps(clean_json(leakage_audit), indent=2, ensure_ascii=False), encoding="utf-8")
    if leakage_audit["result"] != "OK":
        raise RuntimeError(f"Leakage audit failed: {leakage_audit}")

    feature_config = {
        "node_feature_columns": NODE_FEATURE_COLUMNS,
        "edge_feature_columns": EDGE_FEATURE_COLUMNS,
        "forbiddenFeatureColumnsUsed": [],
        "validationCsvUsedOnlyForEvaluation": True,
        "groundTruthUsedForTrainingCleaningOnly": True,
        "trainCleaningAudit": train_cleaning_audit,
        "noGroundTruthFeatures": True,
    }
    fold_config = {
        "run_id": run_id,
        "fold_id": getattr(args, "fold_id", None),
        "model_type": args.model_type,
        "train_start": args.train_start,
        "train_end": args.train_end,
        "test_start": getattr(args, "test_start", None),
        "test_end": getattr(args, "test_end", None),
        "exclude_ips_from_train": sorted(excluded_ips),
        "threshold_method": args.threshold_method,
        "threshold_percentile": args.threshold_percentile,
        "output_subdir": getattr(args, "output_subdir", None),
        "import_to_neo4j": bool(getattr(args, "import_to_neo4j", False)),
        "update_active_model": bool(getattr(args, "update_active_model", False)),
        "validation_csv": str(validation_path),
    }
    fold_config_json.write_text(json.dumps(clean_json(fold_config), indent=2, ensure_ascii=False), encoding="utf-8")
    feature_config_json.write_text(json.dumps(clean_json(feature_config), indent=2, ensure_ascii=False), encoding="utf-8")
    data_feature_config_json.write_text(json.dumps(clean_json(feature_config), indent=2, ensure_ascii=False), encoding="utf-8")
    model_config_json.write_text(json.dumps(clean_json(config), indent=2, ensure_ascii=False), encoding="utf-8")
    data_model_config_json.write_text(json.dumps(clean_json(config), indent=2, ensure_ascii=False), encoding="utf-8")
    training_metrics_payload = {"train_losses": train_losses, "val_losses": val_losses, "best_epoch": best_epoch, "best_val_loss": best_val}
    training_metrics_json.write_text(json.dumps(clean_json(training_metrics_payload), indent=2), encoding="utf-8")
    data_training_metrics_json.write_text(json.dumps(clean_json(training_metrics_payload), indent=2), encoding="utf-8")
    metrics_json.write_text(json.dumps(clean_json(metrics), indent=2, ensure_ascii=False), encoding="utf-8")
    threshold_sweep_json.write_text(json.dumps(clean_json(sweep_rows), indent=2, ensure_ascii=False), encoding="utf-8")

    summary = {
        "status": "ok",
        "runId": run_id,
        "foldId": getattr(args, "fold_id", None),
        "modelType": args.model_type,
        "executionMode": "real_training_inference_evaluation",
        "isExperimentalFold": is_experimental_fold,
        "usesPytorchGeometric": True,
        "usesMessagePassing": True,
        "usesEdgeIndex": True,
        "usesEdgeAttr": True,
        "usesEdgeAttrInMessagePassing": uses_edge_attr,
        "convType": conv_type,
        "trainPeriodStart": args.train_start,
        "trainPeriodEnd": args.train_end,
        "testPeriodStart": getattr(args, "test_start", None),
        "testPeriodEnd": getattr(args, "test_end", None),
        "trainPeriodDays": float((train_end - train_start).total_seconds() / 86400.0) + (1.0 / 86400.0),
        "excludedIpsFromTrain": sorted(excluded_ips),
        "excludedIpsFromTest": [],
        "noGroundTruthFeatures": True,
        "validationCsvUsedOnlyForEvaluation": True,
        "groundTruthUsedForTrainingCleaningOnly": True,
        "importToNeo4j": bool(getattr(args, "import_to_neo4j", False)),
        "updateActiveModel": bool(getattr(args, "update_active_model", False)),
        "rowsNetflow": int(len(netflow)),
        "rowsValidation": int(len(validation)),
        "nodes": int(data.x.shape[0]),
        "train_edges": int(len(score_train_positions)),
        "val_edges": int(len(val_positions)),
        "test_edges": int(len(test_edges)),
        "message_edges": int(data.edge_index.shape[1]),
        "inference_edges": int(len(test_edges)),
        "scoredAllRelationWindows": int(len(scores_df)),
        "scoredRelationWindows": int(len(eval_scores_df)),
        "scoredTestRelationWindows": int(len(eval_scores_df)),
        "scored_flows": int(len(flow_scores)),
        "anomalyRows": int(y_pred.sum()),
        "anomaliesDetected": int(y_pred.sum()),
        "anomalyRate": float(y_pred.mean()),
        "threshold": threshold,
        "thresholdPercentile": args.threshold_percentile,
        "metrics": metrics,
        "periodMetrics": period_results,
        "phaseRecallSummary": phase_summary,
        "dnsDetectionSummary": dns_summary,
        "rawDnsDnstealAnalysis": raw_dns_summary,
        "trainCleaningAudit": train_cleaning_audit,
        "errorAnalysis": error_summary,
        "precision": metrics["precision"],
        "recall": metrics["recall"],
        "f1_score": metrics["f1_score"],
        "f1": metrics["f1_score"],
        "pr_auc": metrics["pr_auc"],
        "roc_auc": metrics["roc_auc"],
        "confusionMatrix": {
            "true_positives": metrics["true_positives"],
            "false_positives": metrics["false_positives"],
            "true_negatives": metrics["true_negatives"],
            "false_negatives": metrics["false_negatives"],
        },
        "leakageAudit": leakage_audit,
        "artifacts": {
            "output_dir": str(data_dir),
            "model_dir": str(model_dir),
            "model": str(model_pt),
            "model_config": str(model_config_json),
            "feature_config": str(feature_config_json),
            "data_model_config": str(data_model_config_json),
            "data_feature_config": str(data_feature_config_json),
            "fold_config": str(fold_config_json),
            "training_summary": str(training_summary_json),
            "training_metrics": str(training_metrics_json),
            "data_training_summary": str(data_training_summary_json),
            "data_training_metrics": str(data_training_metrics_json),
            "pyg_data": str(pyg_data_path),
            "node_mapping": str(node_mapping_json),
            "edge_mapping": str(edge_mapping_csv),
            "train_edges": str(train_edges_csv),
            "test_edges": str(test_edges_csv),
            "inference_edges": str(inference_edges_csv),
            "gnn_scores": str(scores_csv),
            "gnn_scores_all": str(scores_all_csv) if is_experimental_fold else None,
            "gnn_scores_by_flow": str(scores_by_flow_csv),
            "relation_window_evaluation": str(eval_rel_window_csv),
            "flow_level_evaluation": str(eval_flow_level_csv),
            "gnn_metrics": str(metrics_json),
            "threshold_sweep": str(threshold_sweep_json),
            "phase_recall": str(phase_recall_csv),
            "phase_recall_summary": str(phase_recall_summary_json),
            "dns_detection_summary": str(dns_detection_summary_json),
            "dns_score_distribution": str(dns_score_distribution_csv),
            "raw_dns_dnsteal_analysis": str(raw_dns_dnsteal_analysis_json),
            "raw_dns_dnsteal_analysis_csv": str(raw_dns_dnsteal_analysis_csv),
            "error_analysis_summary": str(error_analysis_summary_json),
            "error_analysis_summary_in_errors": str(error_analysis_summary_in_errors_json),
            "false_positives": str(false_positives_csv),
            "false_negatives": str(false_negatives_csv),
            "leakage_audit": str(leakage_audit_json),
            "fold_comparison_summary": str(fold_comparison_summary_json),
        },
        "elapsedSeconds": round(time.time() - start_time, 3),
        "validation": "GNN TRAIN SCORE EVALUATE OK",
    }
    comparison = build_fold_comparison(metrics, summary, dns_summary, phase_summary, period_results)
    fold_comparison_summary_json.write_text(json.dumps(clean_json(comparison), indent=2, ensure_ascii=False), encoding="utf-8")
    report_paths = write_fold_report(summary, period_results, phase_summary, error_summary, comparison, dns_summary, raw_dns_summary) if is_experimental_fold else {}
    summary["foldComparison"] = comparison
    summary["foldReport"] = report_paths
    if report_paths:
        summary["artifacts"].update(report_paths)
    summary = clean_json(summary)
    training_summary_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    data_training_summary_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-type", default="pyg_gnn_v2_netflow")
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--fold-id", default=None)
    parser.add_argument("--train-start", default="2022-01-15T00:00:00")
    parser.add_argument("--train-end", default="2022-01-16T23:59:59")
    parser.add_argument("--test-start", default=None)
    parser.add_argument("--test-end", default=None)
    parser.add_argument("--exclude-ip", action="append", default=[])
    parser.add_argument("--validation-csv", default=str(VALIDATION_CSV.relative_to(ROOT)))
    parser.add_argument("--threshold-method", default="train_percentile")
    parser.add_argument("--threshold-percentile", type=float, default=99.0)
    parser.add_argument("--output-subdir", default=None)
    parser.add_argument("--import-to-neo4j", action="store_true")
    parser.add_argument("--update-active-model", action="store_true")
    parser.add_argument("--epochs", type=int, default=50)
    parser.add_argument("--patience", type=int, default=8)
    parser.add_argument("--hidden-dim", type=int, default=64)
    parser.add_argument("--embedding-dim", type=int, default=32)
    parser.add_argument("--decoder-hidden-dim", type=int, default=96)
    parser.add_argument("--dropout", type=float, default=0.15)
    parser.add_argument("--learning-rate", type=float, default=0.001)
    parser.add_argument("--safe-audit-only", action="store_true", help="Reserved for diagnostics; real training is the default.")
    args = parser.parse_args()
    if args.safe_audit_only:
        raise RuntimeError("safe-audit-only no esta permitido para completar Workflow 02 real.")
    summary = train_and_score(args)
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
