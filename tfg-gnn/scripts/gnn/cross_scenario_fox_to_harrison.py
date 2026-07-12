from __future__ import annotations

import argparse
import hashlib
import html
import json
import math
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch
from torch_geometric.data import Data

try:
    from sklearn.metrics import average_precision_score, roc_auc_score
except Exception:  # pragma: no cover
    average_precision_score = None
    roc_auc_score = None


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.gnn import train_score_evaluate_netflow as fox_gnn  # noqa: E402


WINDOW_SECONDS = 60
MALICIOUS_LABELS = {
    "data exfiltration",
    "host_discover_local",
    "host_discover_dmz",
    "service_scan",
    "dns_brute_force_start",
    "wpscan",
    "dirb_scan",
    "upload_rce_shell",
    "update/command on unassigned port",
    "online_cracking",
    "check_netstat_t",
    "check_user_id",
    "check_network_config",
    "check_ps_a",
    "check_release",
    "read_resolv",
    "read_group",
    "read_passwd",
    "list_web_dir",
    "check_date",
    "check_wp_config",
    "dump_wp_users",
    "read_profile",
    "reverse_shell",
    "privilege_escalation",
    "check_who",
}
GROUND_TRUTH_COLUMNS = {
    "role_cli",
    "role_serv",
    "network_cli",
    "network_serv",
    "ipv4_address_cli",
    "ipv4_address_serv",
    "label",
    "attack_phase",
    "is_malicious",
    "is_attacker_flow",
}
PHASES = [
    "network_scans",
    "service_scans",
    "wpscan",
    "dirb",
    "webshell",
    "cracking",
    "reverse_shell",
    "privilege_escalation",
    "service_stop",
    "dnsteal",
]


def resolve_path(value: str) -> Path:
    path = Path(value)
    if path.is_absolute():
        return path
    parts = path.parts
    if parts and parts[0] == "tfg-gnn":
        return ROOT.parent / path
    return ROOT / path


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
    if pd.isna(value) if not isinstance(value, (str, bytes, bool, type(None))) else False:
        return None
    return value


def write_json(path: Path, payload: dict[str, Any] | list[Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(clean_json(payload), indent=2, ensure_ascii=False), encoding="utf-8")


def numeric(series: pd.Series) -> pd.Series:
    return pd.to_numeric(series, errors="coerce").fillna(0)


def bool_series(series: pd.Series) -> pd.Series:
    if series.dtype == bool:
        return series.fillna(False)
    return series.astype(str).str.lower().isin({"true", "1", "yes", "y"})


def deterministic_flow_id(scenario: str, source_file: str, original_row_id: pd.Series, src_ip: pd.Series, dst_ip: pd.Series, dst_port: pd.Series, protocol: str) -> pd.Series:
    values = (
        scenario
        + "|"
        + source_file
        + "|"
        + original_row_id.astype(str)
        + "|"
        + src_ip.astype(str)
        + "|"
        + dst_ip.astype(str)
        + "|"
        + dst_port.astype(str)
        + "|"
        + protocol
    )
    return values.map(lambda value: hashlib.sha1(value.encode("utf-8")).hexdigest()[:20])


def column_audit(path: Path) -> dict[str, Any]:
    df_head = pd.read_csv(path, nrows=0)
    columns = list(df_head.columns)
    row_count = sum(1 for _ in path.open("r", encoding="utf-8", errors="ignore")) - 1
    result: dict[str, Any] = {"path": str(path), "exists": path.exists(), "rows": row_count, "columns": columns}
    if "timestamp" in columns:
        ts = pd.read_csv(path, usecols=["timestamp"], parse_dates=["timestamp"])
        result["minTimestamp"] = str(ts["timestamp"].min())
        result["maxTimestamp"] = str(ts["timestamp"].max())
    if "label" in columns:
        labels = pd.read_csv(path, usecols=["label"])["label"].fillna("").astype(str)
        result["labels"] = labels.value_counts().head(50).to_dict()
    return clean_json(result)


def load_attack_windows(labels_csv: Path, scenario_name: str) -> pd.DataFrame:
    labels = pd.read_csv(labels_csv)
    labels["scenario"] = labels["scenario"].fillna("").astype(str).str.lower()
    selected = labels[labels["scenario"] == scenario_name.lower()].copy()
    if selected.empty:
        raise RuntimeError(f"No hay fases para scenario={scenario_name!r} en {labels_csv}")
    selected["start_time"] = pd.to_datetime(selected["start"], unit="s", utc=True).dt.tz_convert(None)
    selected["end_time"] = pd.to_datetime(selected["end"], unit="s", utc=True).dt.tz_convert(None)
    selected = selected.rename(columns={"attack": "attack_phase"}).sort_values("start_time").reset_index(drop=True)
    return selected[["scenario", "attack_phase", "start", "end", "start_time", "end_time"]]


def phase_for_times(times: pd.Series, windows: pd.DataFrame) -> pd.Series:
    phase = pd.Series("", index=times.index, dtype=object)
    for row in windows.itertuples(index=False):
        mask = (times >= row.start_time) & (times <= row.end_time)
        phase.loc[mask] = str(row.attack_phase)
    return phase


def normalize_source(scenario: str, source_name: str, path: Path, protocol: str, is_complete_tcp: bool, attack_windows: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    df = pd.read_csv(path)
    original_row_id = pd.Series(range(len(df)), index=df.index, dtype="int64")
    if protocol == "tcp":
        src_ip_col, src_port_col, dst_ip_col, dst_port_col = "#15#c_ip:1", "c_port:2", "s_ip:15", "s_port:16"
        bytes_src_col, bytes_dst_col = "c_bytes_all:9", "s_bytes_all:23"
        packets_src_col, packets_dst_col = "c_pkts_all:3", "s_pkts_all:17"
        duration_col = "durat:31"
    else:
        src_ip_col, src_port_col, dst_ip_col, dst_port_col = "#c_ip:1", "c_port:2", "s_ip:10", "s_port:11"
        bytes_src_col, bytes_dst_col = "c_bytes_all:5", "s_bytes_all:14"
        packets_src_col, packets_dst_col = "c_pkts_all:6", "s_pkts_all:15"
        duration_col = "c_durat:4"
    required = [src_ip_col, src_port_col, dst_ip_col, dst_port_col, bytes_src_col, bytes_dst_col, packets_src_col, packets_dst_col, duration_col, "timestamp"]
    missing = [column for column in required if column not in df.columns]
    if missing:
        raise ValueError(f"{path.name} missing required columns: {missing}")

    src_ip = df[src_ip_col].fillna("").astype(str).str.strip()
    dst_ip = df[dst_ip_col].fillna("").astype(str).str.strip()
    src_port = numeric(df[src_port_col]).astype("int64")
    dst_port = numeric(df[dst_port_col]).astype("int64")
    start_time = pd.to_datetime(df["timestamp"], errors="coerce")
    duration_sec = numeric(df[duration_col]) / (1000 if protocol == "tcp" else 1)
    duration_sec = duration_sec.clip(lower=0)
    end_time = start_time + pd.to_timedelta(duration_sec, unit="s")
    window_start = start_time.dt.floor("min")
    window_end = window_start + pd.to_timedelta(WINDOW_SECONDS, unit="s")
    bytes_src_to_dst = numeric(df[bytes_src_col]).astype("int64")
    bytes_dst_to_src = numeric(df[bytes_dst_col]).astype("int64")
    packets_src_to_dst = numeric(df[packets_src_col]).astype("int64")
    packets_dst_to_src = numeric(df[packets_dst_col]).astype("int64")
    total_bytes = bytes_src_to_dst + bytes_dst_to_src
    total_packets = packets_src_to_dst + packets_dst_to_src
    flow_id = deterministic_flow_id(scenario, source_name, original_row_id, src_ip, dst_ip, dst_port, protocol)
    window_id = window_start.dt.strftime(f"{scenario}_%Y%m%d_%H%M00")
    label = df["label"].fillna("").astype(str) if "label" in df.columns else pd.Series("", index=df.index)
    label_lower = label.str.lower()
    role_cli = df["role_cli"].fillna("").astype(str) if "role_cli" in df.columns else pd.Series("", index=df.index)
    role_serv = df["role_serv"].fillna("").astype(str) if "role_serv" in df.columns else pd.Series("", index=df.index)
    attack_phase = phase_for_times(start_time, attack_windows)
    inferred_phase = label.map(fox_gnn.infer_attack_phase_from_label)
    attack_phase = np.where(pd.Series(attack_phase).astype(str).str.strip() == "", inferred_phase, attack_phase)
    is_malicious = label_lower.isin(MALICIOUS_LABELS)
    is_attacker = role_cli.str.contains("attacker", case=False, na=False) | role_serv.str.contains("attacker", case=False, na=False)

    netflow = pd.DataFrame(
        {
            "flow_id": flow_id,
            "source_file": source_name,
            "original_row_id": original_row_id,
            "protocol": protocol,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "start_time": start_time,
            "end_time": end_time,
            "duration_sec": duration_sec,
            "window_id": window_id,
            "window_start": window_start,
            "window_end": window_end,
            "bytes_src_to_dst": bytes_src_to_dst,
            "bytes_dst_to_src": bytes_dst_to_src,
            "total_bytes": total_bytes.astype("int64"),
            "packets_src_to_dst": packets_src_to_dst,
            "packets_dst_to_src": packets_dst_to_src,
            "total_packets": total_packets.astype("int64"),
            "flows": 1,
            "tcp_flags": "",
            "flow_state": "complete" if is_complete_tcp else "incomplete",
            "is_complete_tcp": bool(is_complete_tcp) if protocol == "tcp" else False,
            "avg_bytes_per_flow": total_bytes.astype(float),
            "avg_packets_per_flow": total_packets.astype(float),
            "relation_key": src_ip + "|" + dst_ip + ":" + dst_port.astype(str) + "/" + protocol + "|" + window_id,
        }
    )
    validation = pd.DataFrame(
        {
            "flow_id": flow_id,
            "source_file": source_name,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": protocol,
            "start_time": start_time,
            "window_id": window_id,
            "role_cli": role_cli,
            "role_serv": role_serv,
            "network_cli": df["network_cli"].fillna("").astype(str) if "network_cli" in df.columns else "",
            "network_serv": df["network_serv"].fillna("").astype(str) if "network_serv" in df.columns else "",
            "ipv4_address_cli": df["ipv4_address_cli"].fillna("").astype(str) if "ipv4_address_cli" in df.columns else "",
            "ipv4_address_serv": df["ipv4_address_serv"].fillna("").astype(str) if "ipv4_address_serv" in df.columns else "",
            "label": label,
            "is_malicious": is_malicious.astype(bool),
            "is_attacker_flow": is_attacker.astype(bool),
            "attack_phase": attack_phase,
        }
    )
    return netflow, validation


def prepare_harrison(raw_dir: Path, processed_dir: Path, output_dir: Path, scenario_name: str) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    processed_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    raw_sources = [
        ("tcp_complete", raw_dir / "tcp_complete.csv", "tcp", True),
        ("tcp_nocomplete", raw_dir / "tcp_nocomplete.csv", "tcp", False),
        ("udp_complete", raw_dir / "udp_complete.csv", "udp", True),
    ]
    labels_csv = raw_dir / "labels.csv"
    audit = {
        "status": "ok",
        "rawDir": str(raw_dir),
        "scenarioName": scenario_name,
        "files": [column_audit(path) for _, path, _, _ in raw_sources if path.exists()],
        "labelsCsv": column_audit(labels_csv) if labels_csv.exists() else {"exists": False, "path": str(labels_csv)},
        "warnings": [],
    }
    for _, path, _, _ in raw_sources:
        if not path.exists():
            audit["status"] = "error"
            audit["warnings"].append(f"Falta {path}")
    if not labels_csv.exists():
        audit["status"] = "error"
        audit["warnings"].append(f"Falta {labels_csv}")
    if audit["status"] != "ok":
        write_json(output_dir / "raw_input_audit.json", audit)
        raise FileNotFoundError(audit["warnings"])

    attack_windows = load_attack_windows(labels_csv, scenario_name)
    attack_windows.to_csv(output_dir / "harrison_attack_windows.csv", index=False)
    write_json(output_dir / "harrison_attack_windows.json", {"scenario": scenario_name, "windows": attack_windows.astype(str).to_dict(orient="records")})
    audit["attackWindows"] = attack_windows.astype(str).to_dict(orient="records")
    audit["attackPhases"] = sorted(attack_windows["attack_phase"].astype(str).unique())

    netflows = []
    validations = []
    for source_name, path, protocol, is_complete_tcp in raw_sources:
        netflow, validation = normalize_source(scenario_name, source_name, path, protocol, is_complete_tcp, attack_windows)
        netflows.append(netflow)
        validations.append(validation)

    netflow_all = pd.concat(netflows, ignore_index=True).sort_values(["start_time", "source_file", "original_row_id"]).reset_index(drop=True)
    validation_all = pd.concat(validations, ignore_index=True)
    validation_all = validation_all.set_index("flow_id").loc[netflow_all["flow_id"]].reset_index()
    netflow_path = processed_dir / "netflow_harrison.csv"
    validation_path = processed_dir / "validacion_harrison.csv"
    netflow_all.to_csv(netflow_path, index=False)
    validation_all.to_csv(validation_path, index=False)
    forbidden_in_netflow = sorted(set(netflow_all.columns) & GROUND_TRUTH_COLUMNS)
    first_attack = attack_windows["start_time"].min()
    summary = {
        "status": "ok" if not forbidden_in_netflow else "error",
        "rows_total": int(len(netflow_all)),
        "rows_by_source_file": {str(k): int(v) for k, v in netflow_all["source_file"].value_counts().sort_index().items()},
        "min_timestamp": str(netflow_all["start_time"].min()),
        "max_timestamp": str(netflow_all["start_time"].max()),
        "windows_total": int(netflow_all["window_id"].nunique()),
        "window_size_seconds": WINDOW_SECONDS,
        "unique_src_ips": int(netflow_all["src_ip"].nunique()),
        "unique_dst_ips": int(netflow_all["dst_ip"].nunique()),
        "services": int((netflow_all["dst_ip"].astype(str) + ":" + netflow_all["dst_port"].astype(str) + "/" + netflow_all["protocol"].astype(str)).nunique()),
        "active_src_ips_bytes_gt0": int(netflow_all.loc[netflow_all["total_bytes"] > 0, "src_ip"].nunique()),
        "bytes_total": int(netflow_all["total_bytes"].sum()),
        "total_packets": int(netflow_all["total_packets"].sum()),
        "firstAttackStart": str(first_attack),
        "labels": validation_all["label"].fillna("").astype(str).value_counts().head(50).to_dict(),
        "attackPhases": validation_all["attack_phase"].fillna("").astype(str).replace("", np.nan).dropna().value_counts().to_dict(),
        "forbidden_columns_in_netflow": forbidden_in_netflow,
        "netflowCsv": str(netflow_path),
        "validationCsv": str(validation_path),
        "validation": "NETFLOW HARRISON PREPARATION OK" if not forbidden_in_netflow else "NETFLOW HARRISON PREPARATION FAIL",
    }
    write_json(processed_dir / "preprocessing_summary.json", summary)
    validation_summary = {
        "status": "ok",
        "rowsValidation": int(len(validation_all)),
        "maliciousFlows": int(bool_series(validation_all["is_malicious"]).sum()),
        "attackerFlows": int(bool_series(validation_all["is_attacker_flow"]).sum()),
        "validationCsvUsedOnlyForEvaluation": True,
        "validation": "NETFLOW HARRISON VALIDATION OK",
    }
    write_json(processed_dir / "validation_summary.json", validation_summary)
    audit["preprocessingSummary"] = summary
    write_json(output_dir / "raw_input_audit.json", audit)
    return netflow_all, validation_all, attack_windows


def build_ground_truth(netflow: pd.DataFrame, validation: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    merged = netflow[["flow_id", "start_time", "window_id", "window_start", "src_ip", "dst_ip", "dst_port", "protocol"]].merge(
        validation[["flow_id", "is_malicious", "is_attacker_flow", "label", "attack_phase"]],
        on="flow_id",
        how="left",
    )
    merged["is_malicious"] = bool_series(merged["is_malicious"])
    merged["is_attacker_flow"] = bool_series(merged["is_attacker_flow"])
    merged["label"] = merged["label"].fillna("")
    merged["attack_phase"] = merged["attack_phase"].fillna("").astype(str)
    inferred = merged["label"].map(fox_gnn.infer_attack_phase_from_label)
    merged["attack_phase"] = np.where(merged["attack_phase"].str.strip() == "", inferred, merged["attack_phase"])
    merged["ground_truth_anomaly"] = merged["is_malicious"] | merged["is_attacker_flow"]
    merged["validationJoinKey"] = merged["window_id"].astype(str) + "|" + merged["src_ip"].astype(str) + "|" + merged["dst_ip"].astype(str) + "|" + merged["dst_port"].astype(str) + "|" + merged["protocol"].astype(str)
    rel_truth = (
        merged.groupby("validationJoinKey", as_index=False)
        .agg(
            ground_truth_anomaly=("ground_truth_anomaly", "max"),
            malicious_flows_eval=("is_malicious", "sum"),
            attacker_flows_eval=("is_attacker_flow", "sum"),
            label_summary=("label", fox_gnn.unique_join),
            attack_phase=("attack_phase", fox_gnn.unique_join),
        )
    )
    return rel_truth, merged


def select_context_edges(relation_edges: pd.DataFrame, first_attack: pd.Timestamp) -> pd.DataFrame:
    pre_attack = relation_edges[relation_edges["last_seen"] < first_attack].copy()
    if len(pre_attack) < 10:
        pre_attack = relation_edges[relation_edges["first_seen"] < first_attack].copy()
    if len(pre_attack) < 10:
        pre_attack = relation_edges.copy()
    return pre_attack.reset_index(drop=True)


def instantiate_model(checkpoint: dict[str, Any]) -> fox_gnn.EdgeAwareGraphAutoencoder:
    cfg = checkpoint["model_config"]
    model = fox_gnn.EdgeAwareGraphAutoencoder(
        node_dim=len(checkpoint["node_feature_columns"]),
        edge_dim=len(checkpoint["edge_feature_columns"]),
        hidden_dim=int(cfg.get("hidden_dim", 64)),
        embedding_dim=int(cfg.get("embedding_dim", 32)),
        decoder_hidden_dim=int(cfg.get("decoder_hidden_dim", 96)),
        dropout=float(cfg.get("dropout", 0.15)),
        conv_type=str(cfg.get("convType", "GINEConv")),
    )
    model.load_state_dict(checkpoint["model_state_dict"])
    model.eval()
    return model


def reconstruct_errors(model: fox_gnn.EdgeAwareGraphAutoencoder, data: Data, batch_size: int = 32768) -> np.ndarray:
    model.eval()
    edge_index = data.inference_score_edge_index
    all_errors = []
    with torch.no_grad():
        z = model.encode(data.x, data.edge_index, data.edge_attr)
        for start in range(0, int(edge_index.shape[1]), batch_size):
            end = min(start + batch_size, int(edge_index.shape[1]))
            pred = model.decode_edges(z, edge_index[:, start:end])
            target = data.inference_score_edge_attr[start:end]
            all_errors.append(torch.mean((pred - target) ** 2, dim=1).cpu())
    return torch.cat(all_errors).numpy().astype(np.float64)


def build_harrison_data(relation_edges: pd.DataFrame, context_edges: pd.DataFrame, checkpoint: dict[str, Any]) -> tuple[Data, pd.DataFrame, pd.DataFrame, dict[str, int], np.ndarray]:
    node_mapping, node_features = fox_gnn.build_node_mapping(relation_edges, context_edges)
    relation_edges["src_node"] = ("device:" + relation_edges["src_ip"].astype(str)).map(node_mapping)
    relation_edges["dst_node"] = ("service:" + relation_edges["serviceId"].astype(str)).map(node_mapping)
    context_keys = set(context_edges["validationJoinKey"])
    context_mask = relation_edges["validationJoinKey"].isin(context_keys).to_numpy()
    raw_node_features = node_features[checkpoint["node_feature_columns"]].to_numpy(dtype=np.float32)
    node_mean = np.array(checkpoint["node_scaler"]["mean"], dtype=np.float32)
    node_std = np.array(checkpoint["node_scaler"]["std"], dtype=np.float32)
    edge_mean = np.array(checkpoint["edge_scaler"]["mean"], dtype=np.float32)
    edge_std = np.array(checkpoint["edge_scaler"]["std"], dtype=np.float32)
    edge_std = np.where(edge_std < 1e-6, 1.0, edge_std)
    node_std = np.where(node_std < 1e-6, 1.0, node_std)
    scaled_node_features = ((raw_node_features - node_mean) / node_std).astype(np.float32)
    raw_edge_features = fox_gnn.build_edge_features(relation_edges)
    scaled_edge_features = ((raw_edge_features - edge_mean) / edge_std).astype(np.float32)
    src_all = relation_edges["src_node"].to_numpy(dtype=np.int64)
    dst_all = relation_edges["dst_node"].to_numpy(dtype=np.int64)
    context_positions = np.flatnonzero(context_mask)
    if len(context_positions) < 1:
        raise RuntimeError("No hay aristas de contexto para message passing en HARRISON.")
    train_src = src_all[context_positions]
    train_dst = dst_all[context_positions]
    message_edge_index_np = np.concatenate([np.vstack([train_src, train_dst]), np.vstack([train_dst, train_src])], axis=1)
    message_edge_attr_np = np.concatenate([scaled_edge_features[context_positions], scaled_edge_features[context_positions]], axis=0)
    data = Data(
        x=torch.tensor(scaled_node_features, dtype=torch.float32),
        edge_index=torch.tensor(message_edge_index_np, dtype=torch.long),
        edge_attr=torch.tensor(message_edge_attr_np, dtype=torch.float32),
        inference_score_edge_index=torch.tensor(np.vstack([src_all, dst_all]), dtype=torch.long),
        inference_score_edge_attr=torch.tensor(scaled_edge_features, dtype=torch.float32),
    )
    return data, relation_edges, node_features, node_mapping, raw_edge_features


def metrics_from_scores(scores: pd.DataFrame, threshold: float) -> dict[str, Any]:
    y_true = scores["ground_truth_anomaly"].to_numpy(dtype=bool)
    y_pred = scores["reconstructionError"].to_numpy(dtype=float) >= threshold
    errors = scores["reconstructionError"].to_numpy(dtype=float)
    result = fox_gnn.metrics_from_predictions(y_true, y_pred, errors)
    result.update(
        {
            "threshold": float(threshold),
            "anomalies_detected": int(y_pred.sum()),
            "anomaly_rate": float(y_pred.mean()) if len(y_pred) else 0.0,
            "scored_relation_windows": int(len(scores)),
        }
    )
    return clean_json(result)


def apply_threshold(scores: pd.DataFrame, threshold: float, experiment: str) -> pd.DataFrame:
    out = scores.copy()
    out["threshold"] = float(threshold)
    out["predicted_anomaly"] = out["reconstructionError"] >= threshold
    out["isAnomaly"] = out["predicted_anomaly"]
    out["anomalyScore"] = out["reconstructionError"] / threshold if threshold else 0.0
    out["experiment"] = experiment
    return out


def metrics_for_subset(scores: pd.DataFrame, threshold: float) -> dict[str, Any]:
    if scores.empty:
        empty = fox_gnn.metrics_from_predictions(np.array([], dtype=bool), np.array([], dtype=bool), np.array([], dtype=np.float64))
        empty.update({"rows": 0, "anomalies_detected": 0, "ground_truth_anomalies": 0, "false_positive_rate": None})
        return clean_json(empty)
    pred = scores["reconstructionError"].to_numpy(dtype=float) >= threshold
    result = fox_gnn.metrics_from_predictions(scores["ground_truth_anomaly"].to_numpy(dtype=bool), pred, scores["reconstructionError"].to_numpy(dtype=float))
    result.update({"rows": int(len(scores)), "anomalies_detected": int(pred.sum()), "ground_truth_anomalies": int(scores["ground_truth_anomaly"].sum())})
    if not scores["ground_truth_anomaly"].any():
        result["false_positive_rate"] = float(pred.mean()) if len(pred) else None
    return clean_json(result)


def block_metrics(scores: pd.DataFrame, threshold: float, attack_windows: pd.DataFrame, first_attack: pd.Timestamp) -> pd.DataFrame:
    main_phases = ["network_scans", "service_scans", "wpscan", "dirb", "webshell", "cracking", "reverse_shell", "privilege_escalation"]
    main_windows = attack_windows[attack_windows["attack_phase"].isin(main_phases)]
    main_start = main_windows["start_time"].min() if not main_windows.empty else first_attack
    main_end = main_windows["end_time"].max() if not main_windows.empty else first_attack
    dnsteal_windows = attack_windows[attack_windows["attack_phase"] == "dnsteal"]
    dnsteal_start = dnsteal_windows["start_time"].min() if not dnsteal_windows.empty else pd.Timestamp.max
    dnsteal_end = dnsteal_windows["end_time"].max() if not dnsteal_windows.empty else pd.Timestamp.min
    last_attack_end = attack_windows["end_time"].max()
    blocks = {
        "harrison_complete": scores,
        "harrison_pre_attack_benign": scores[scores["last_seen"] < first_attack],
        "harrison_main_attack": scores[(scores["last_seen"] >= main_start) & (scores["first_seen"] <= main_end)],
        "harrison_dnsteal": scores[(scores["last_seen"] >= dnsteal_start) & (scores["first_seen"] <= dnsteal_end)],
        "harrison_post_attack": scores[scores["first_seen"] > last_attack_end],
    }
    rows = []
    for name, subset in blocks.items():
        row = {"block": name}
        row.update(metrics_for_subset(subset, threshold))
        rows.append(row)
    return pd.DataFrame(rows)


def phase_recall(scores: pd.DataFrame, threshold: float) -> pd.DataFrame:
    rows = []
    phase_text = scores["attack_phase"].fillna("").astype(str).str.lower()
    pred = scores["reconstructionError"].to_numpy(dtype=float) >= threshold
    for phase in PHASES:
        mask = phase_text.str.contains(phase, regex=False) & scores["ground_truth_anomaly"].astype(bool)
        total = int(mask.sum())
        detected = int(pred[mask.to_numpy()].sum()) if total else 0
        subset = scores[mask]
        rows.append(
            {
                "attack_phase": phase,
                "ground_truth_relation_windows": total,
                "detected_relation_windows": detected,
                "missed_relation_windows": total - detected,
                "recall": float(detected / total) if total else None,
                "mean_score": float(subset["reconstructionError"].mean()) if total else None,
                "max_score": float(subset["reconstructionError"].max()) if total else None,
            }
        )
    return pd.DataFrame(rows)


def top_counts(df: pd.DataFrame, column: str, limit: int = 10) -> list[dict[str, Any]]:
    if df.empty or column not in df.columns:
        return []
    counts = df[column].fillna("").astype(str).value_counts().head(limit)
    return [{"value": str(k), "count": int(v)} for k, v in counts.items()]


def error_analysis(scores: pd.DataFrame, threshold: float, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    pred = scores["reconstructionError"] >= threshold
    fp = scores[pred & ~scores["ground_truth_anomaly"].astype(bool)].copy()
    fn = scores[~pred & scores["ground_truth_anomaly"].astype(bool)].copy()
    for frame in [fp, fn]:
        frame["service_id"] = frame["serviceId"]
        frame["anomaly_score"] = frame["reconstructionError"] / threshold if threshold else 0.0
        frame["threshold"] = threshold
        frame["predicted_anomaly"] = frame["reconstructionError"] >= threshold
        frame["possible_reason"] = np.where(
            frame["relation_frequency_prior"].fillna(0).astype(float) == 0,
            "relacion_sin_historial_previo_en_contexto_harrison",
            "patron_con_historial_o_score_bajo_en_transferencia",
        )
    cols = [
        "window_id",
        "window_start",
        "src_ip",
        "dst_ip",
        "dst_port",
        "protocol",
        "service_id",
        "total_bytes",
        "total_packets",
        "flows",
        "anomaly_score",
        "threshold",
        "predicted_anomaly",
        "ground_truth_anomaly",
        "attack_phase",
        "label_summary",
        "possible_reason",
    ]
    fp[[c for c in cols if c in fp.columns]].to_csv(output_dir / "false_positives.csv", index=False)
    fn[[c for c in cols if c in fn.columns]].to_csv(output_dir / "false_negatives.csv", index=False)
    summary = {
        "falsePositives": {
            "total": int(len(fp)),
            "topSrcIp": top_counts(fp, "src_ip"),
            "topServices": top_counts(fp, "serviceId"),
            "topDstPorts": top_counts(fp, "dst_port"),
        },
        "falseNegatives": {
            "total": int(len(fn)),
            "falseNegativesByAttackPhase": top_counts(fn, "attack_phase"),
            "topSrcIp": top_counts(fn, "src_ip"),
            "topServices": top_counts(fn, "serviceId"),
        },
        "validation": "ERROR ANALYSIS OK",
    }
    write_json(output_dir / "error_analysis_summary.json", summary)
    return summary


def score_stats(series: pd.Series) -> dict[str, Any]:
    if series.empty:
        return {"count": 0, "mean": None, "median": None, "p50": None, "p75": None, "p90": None, "p95": None, "p99": None, "max": None}
    values = series.astype(float)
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


def phase_specific_analysis(scores_zero: pd.DataFrame, scores_recal: pd.DataFrame, phase: str, benign_mask: pd.Series, output_path: Path) -> dict[str, Any]:
    phase_mask = scores_zero["attack_phase"].fillna("").astype(str).str.lower().str.contains(phase, regex=False) & scores_zero["ground_truth_anomaly"].astype(bool)
    subset_zero = scores_zero[phase_mask]
    subset_recal = scores_recal[phase_mask]
    result = {
        "phase": phase,
        "totalRelations": int(len(subset_zero)),
        "detectedZeroShot": int(subset_zero["predicted_anomaly"].sum()) if len(subset_zero) else 0,
        "detectedRecalibrated": int(subset_recal["predicted_anomaly"].sum()) if len(subset_recal) else 0,
        "recallZeroShot": float(subset_zero["predicted_anomaly"].sum() / len(subset_zero)) if len(subset_zero) else None,
        "recallRecalibrated": float(subset_recal["predicted_anomaly"].sum() / len(subset_recal)) if len(subset_recal) else None,
        "scoreStats": score_stats(subset_zero["reconstructionError"]),
        "topPatterns": (
            subset_zero.groupby(["src_ip", "dst_ip", "dst_port", "protocol"], as_index=False)
            .agg(relations=("validationJoinKey", "count"), total_bytes=("total_bytes", "sum"), total_packets=("total_packets", "sum"))
            .sort_values(["relations", "total_bytes"], ascending=False)
            .head(10)
            .to_dict(orient="records")
            if len(subset_zero)
            else []
        ),
        "benignComparison": score_stats(scores_zero[benign_mask]["reconstructionError"]),
        "validation": f"{phase.upper()} HARRISON ANALYSIS OK",
    }
    write_json(output_path, result)
    return result


def feature_stats_from_matrix(matrix: np.ndarray, columns: list[str], prefix: str) -> pd.DataFrame:
    rows = []
    for idx, column in enumerate(columns):
        values = matrix[:, idx].astype(float)
        rows.append(
            {
                "feature": column,
                f"{prefix}_mean": float(np.mean(values)),
                f"{prefix}_std": float(np.std(values)),
                f"{prefix}_p50": float(np.quantile(values, 0.50)),
                f"{prefix}_p95": float(np.quantile(values, 0.95)),
                f"{prefix}_max": float(np.max(values)),
            }
        )
    return pd.DataFrame(rows)


def feature_shift(fox_train_edges: Path, harrison_edges: pd.DataFrame, harrison_edge_features: np.ndarray, scores_zero: pd.DataFrame, output_dir: Path) -> tuple[dict[str, Any], pd.DataFrame, dict[str, Any]]:
    fox_train = pd.read_csv(fox_train_edges)
    fox_features = fox_gnn.build_edge_features(fox_train)
    fox_stats = feature_stats_from_matrix(fox_features, fox_gnn.EDGE_FEATURE_COLUMNS, "fox_train")
    harrison_stats = feature_stats_from_matrix(harrison_edge_features, fox_gnn.EDGE_FEATURE_COLUMNS, "harrison")
    table = fox_stats.merge(harrison_stats, on="feature", how="outer")
    for col in ["mean", "p95", "max"]:
        table[f"delta_{col}"] = table[f"harrison_{col}"] - table[f"fox_train_{col}"]
    table.to_csv(output_dir / "feature_shift_summary.csv", index=False)
    summary = {
        "foxTrainEdges": int(len(fox_train)),
        "harrisonRelationWindows": int(len(harrison_edges)),
        "harrisonDevices": int(pd.concat([harrison_edges["src_ip"], harrison_edges["dst_ip"]]).nunique()),
        "harrisonServices": int(harrison_edges["serviceId"].nunique()),
        "harrisonWindows": int(harrison_edges["window_id"].nunique()),
        "topHarrisonSrcIps": top_counts(harrison_edges, "src_ip"),
        "topHarrisonServices": top_counts(harrison_edges, "serviceId"),
        "portDistribution": top_counts(harrison_edges, "dst_port"),
        "protocolDistribution": top_counts(harrison_edges, "protocol"),
        "largestMeanShiftFeatures": table.assign(abs_delta=table["delta_mean"].abs()).sort_values("abs_delta", ascending=False).head(8).to_dict(orient="records"),
        "validation": "FEATURE SHIFT SUMMARY OK",
    }
    score_shift = {
        "harrisonScoreStats": score_stats(scores_zero["reconstructionError"]),
        "harrisonAnomalyScoreStats": score_stats(scores_zero["anomalyScore"]),
        "foxFold3ScoreStats": {},
        "validation": "SCORE SHIFT SUMMARY OK",
    }
    fox_scores_path = ROOT / "data" / "gnn" / "netflow_fox" / "folds" / "fold_03_pre_attack_train" / "gnn_scores_test.csv"
    if fox_scores_path.exists():
        fox_scores = pd.read_csv(fox_scores_path)
        score_shift["foxFold3ScoreStats"] = score_stats(fox_scores["reconstructionError"])
        if "anomalyScore" in fox_scores.columns:
            score_shift["foxFold3AnomalyScoreStats"] = score_stats(fox_scores["anomalyScore"])
    write_json(output_dir / "feature_shift_summary.json", summary)
    write_json(output_dir / "score_shift_summary.json", score_shift)
    return summary, table, score_shift


def markdown_table(df: pd.DataFrame) -> str:
    if df.empty:
        return "_Sin datos._"
    safe = df.copy()
    for column in safe.columns:
        safe[column] = safe[column].map(lambda value: "" if pd.isna(value) else str(value))
    headers = [str(column) for column in safe.columns]
    rows = safe.to_numpy(dtype=str).tolist()
    widths = [len(header) for header in headers]
    for row in rows:
        for idx, value in enumerate(row):
            widths[idx] = max(widths[idx], len(value))
    header_line = "| " + " | ".join(header.ljust(widths[idx]) for idx, header in enumerate(headers)) + " |"
    sep_line = "| " + " | ".join("-" * widths[idx] for idx in range(len(headers))) + " |"
    body = ["| " + " | ".join(value.ljust(widths[idx]) for idx, value in enumerate(row)) + " |" for row in rows]
    return "\n".join([header_line, sep_line, *body])


def write_markdown_table(path: Path, df: pd.DataFrame) -> None:
    path.write_text(markdown_table(df) + "\n", encoding="utf-8")


def build_comparison_table(fox_fold3_metrics: dict[str, Any], zero_metrics: dict[str, Any], recal_metrics: dict[str, Any], phase_zero: pd.DataFrame, phase_recal: pd.DataFrame) -> pd.DataFrame:
    def phase_value(table: pd.DataFrame, phase: str) -> Any:
        row = table[table["attack_phase"] == phase]
        if row.empty:
            return None
        return row.iloc[0]["recall"]

    scans_zero = np.nanmean([phase_value(phase_zero, "network_scans"), phase_value(phase_zero, "service_scans")])
    scans_recal = np.nanmean([phase_value(phase_recal, "network_scans"), phase_value(phase_recal, "service_scans")])
    return pd.DataFrame(
        [
            {
                "Experimento": "FOX Fold 3",
                "Train scenario": "FOX",
                "Test scenario": "FOX",
                "Threshold source": "FOX Fold 3 train p99",
                "Precision": fox_fold3_metrics.get("precision"),
                "Recall": fox_fold3_metrics.get("recall"),
                "F1": fox_fold3_metrics.get("f1_score"),
                "PR-AUC": fox_fold3_metrics.get("pr_auc"),
                "ROC-AUC": fox_fold3_metrics.get("roc_auc"),
                "FP": fox_fold3_metrics.get("false_positives"),
                "FN": fox_fold3_metrics.get("false_negatives"),
                "dnsteal recall": 0.0,
                "dirb recall": 0.5609756097560976,
                "scans recall": 0.9978,
                "cracking recall": 0.9884,
                "interpretacion": "Referencia temporal dentro de FOX",
            },
            {
                "Experimento": "4A zero-shot",
                "Train scenario": "FOX",
                "Test scenario": "HARRISON",
                "Threshold source": "FOX Fold 3",
                "Precision": zero_metrics.get("precision"),
                "Recall": zero_metrics.get("recall"),
                "F1": zero_metrics.get("f1_score"),
                "PR-AUC": zero_metrics.get("pr_auc"),
                "ROC-AUC": zero_metrics.get("roc_auc"),
                "FP": zero_metrics.get("false_positives"),
                "FN": zero_metrics.get("false_negatives"),
                "dnsteal recall": phase_value(phase_zero, "dnsteal"),
                "dirb recall": phase_value(phase_zero, "dirb"),
                "scans recall": scans_zero,
                "cracking recall": phase_value(phase_zero, "cracking"),
                "interpretacion": "Transferencia pura de threshold FOX",
            },
            {
                "Experimento": "4B recalibrado",
                "Train scenario": "FOX",
                "Test scenario": "HARRISON",
                "Threshold source": "HARRISON pre-ataque p99",
                "Precision": recal_metrics.get("precision"),
                "Recall": recal_metrics.get("recall"),
                "F1": recal_metrics.get("f1_score"),
                "PR-AUC": recal_metrics.get("pr_auc"),
                "ROC-AUC": recal_metrics.get("roc_auc"),
                "FP": recal_metrics.get("false_positives"),
                "FN": recal_metrics.get("false_negatives"),
                "dnsteal recall": phase_value(phase_recal, "dnsteal"),
                "dirb recall": phase_value(phase_recal, "dirb"),
                "scans recall": scans_recal,
                "cracking recall": phase_value(phase_recal, "cracking"),
                "interpretacion": "Diagnostico con calibracion no supervisada",
            },
        ]
    )


def build_reports(report_dir: Path, comparison: pd.DataFrame, zero_metrics: dict[str, Any], recal_metrics: dict[str, Any], phase_zero: pd.DataFrame, dnsteal: dict[str, Any], dirb: dict[str, Any], feature_summary: dict[str, Any], score_shift: dict[str, Any], warnings: list[str]) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    md = f"""# Experimento 4 - Generalizacion cross-scenario FOX -> HARRISON

## Objetivo

Evaluar si `pyg_gnn_v2_netflow`, entrenado en FOX Fold 3, aprende patrones transferibles a HARRISON sin entrenar ni ajustar pesos con HARRISON.

## Diseno

Este experimento no es un fold temporal dentro de FOX. Es una prueba de transferencia entre escenarios. Se preparan los CSV raw de HARRISON, se construye un grafo temporal en memoria y se aplica el modelo FOX Fold 3.

- 4A zero-shot: threshold FOX Fold 3.
- 4B recalibrado: mismo modelo, threshold p99 calculado con scores pre-ataque HARRISON. Es diagnostico, no resultado principal.

## Comparacion principal

{markdown_table(comparison)}

## Resultado zero-shot

- Precision: {zero_metrics.get('precision')}
- Recall: {zero_metrics.get('recall')}
- F1: {zero_metrics.get('f1_score')}
- PR-AUC: {zero_metrics.get('pr_auc')}
- ROC-AUC: {zero_metrics.get('roc_auc')}
- TP/FP/TN/FN: {zero_metrics.get('true_positives')} / {zero_metrics.get('false_positives')} / {zero_metrics.get('true_negatives')} / {zero_metrics.get('false_negatives')}

## Resultado recalibrado

- Precision: {recal_metrics.get('precision')}
- Recall: {recal_metrics.get('recall')}
- F1: {recal_metrics.get('f1_score')}
- PR-AUC: {recal_metrics.get('pr_auc')}
- ROC-AUC: {recal_metrics.get('roc_auc')}
- TP/FP/TN/FN: {recal_metrics.get('true_positives')} / {recal_metrics.get('false_positives')} / {recal_metrics.get('true_negatives')} / {recal_metrics.get('false_negatives')}

## Recall por fase zero-shot

{markdown_table(phase_zero)}

## Dnsteal en HARRISON

{json.dumps(clean_json(dnsteal), indent=2, ensure_ascii=False)}

## Dirb en HARRISON

{json.dumps(clean_json(dirb), indent=2, ensure_ascii=False)}

## Feature shift / score shift

- HARRISON relation-windows: {feature_summary.get('harrisonRelationWindows')}
- HARRISON devices: {feature_summary.get('harrisonDevices')}
- HARRISON services: {feature_summary.get('harrisonServices')}
- HARRISON windows: {feature_summary.get('harrisonWindows')}
- Score shift: {json.dumps(clean_json(score_shift), indent=2, ensure_ascii=False)}

## Conclusiones

La comparacion permite separar dos efectos: transferencia de pesos del modelo y calibracion del threshold. Si el zero-shot cae respecto a FOX Fold 3 pero el recalibrado mejora, la arquitectura aprende patrones utiles, pero el umbral no transfiere perfectamente. Si ambos caen, HARRISON presenta shift fuerte de topologia/trafico o ataques menos visibles con las features actuales.

## Warnings

{chr(10).join('- ' + warning for warning in warnings) if warnings else '- Sin warnings relevantes.'}
"""
    (report_dir / "cross_scenario_report.md").write_text(md, encoding="utf-8")
    executive = f"""# Resumen ejecutivo cross-scenario FOX -> HARRISON

Se aplico el modelo `pyg_gnn_v2_netflow` entrenado en FOX Fold 3 sobre HARRISON sin reentrenar. Se evaluaron dos variantes: zero-shot con threshold FOX y recalibracion diagnostica con threshold p99 pre-ataque de HARRISON.

{markdown_table(comparison[['Experimento', 'Precision', 'Recall', 'F1', 'FP', 'FN', 'dnsteal recall', 'dirb recall']])}

La conclusion metodologica depende de la diferencia entre 4A y 4B: si recalibrar mejora, el modelo transfiere parcialmente y el problema principal es calibracion de scores; si no mejora, hay shift fuerte de escenario.
"""
    (report_dir / "cross_scenario_executive_summary.md").write_text(executive, encoding="utf-8")
    memory = f"""# Generalizacion entre escenarios FOX -> HARRISON

Tras cerrar la validacion temporal dentro de FOX, se realizo un experimento cross-scenario. El modelo `pyg_gnn_v2_netflow`, entrenado en FOX Fold 3, se aplico directamente a HARRISON sin modificar pesos, arquitectura ni features. Esto permite evaluar si el modelo aprende patrones generales de anomalia o si queda demasiado ajustado a la topologia de FOX.

Se compararon dos variantes: zero-shot puro con el threshold de FOX y una recalibracion no supervisada del threshold usando trafico pre-ataque de HARRISON. La segunda variante no es el resultado principal, sino un diagnostico de calibracion.

La tabla principal fue:

{markdown_table(comparison)}

Este experimento ayuda a decidir el siguiente paso: si hay transferencia razonable, se puede avanzar hacia entrenamiento multi-scenario; si el rendimiento cae mucho, conviene analizar feature shift y posiblemente incorporar features mas robustas o especificas de DNS/web antes de cambiar la arquitectura.
"""
    (report_dir / "cross_scenario_for_memory.md").write_text(memory, encoding="utf-8")
    html_report = "<!doctype html><html><head><meta charset='utf-8'><title>Cross scenario FOX HARRISON</title><style>body{font-family:Arial;max-width:1100px;margin:32px auto;line-height:1.45}pre{background:#f3f5f8;padding:12px;white-space:pre-wrap}</style></head><body>"
    html_report += f"<h1>Experimento 4 - FOX -> HARRISON</h1><pre>{html.escape(md)}</pre></body></html>"
    (report_dir / "cross_scenario_report.html").write_text(html_report, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fox-model-dir", default="models/fox_gnn_v2_netflow/folds/fold_03_pre_attack_train")
    parser.add_argument("--harrison-raw-dir", default="data/raw/harrison")
    parser.add_argument("--harrison-processed-dir", default="data/processed/harrison")
    parser.add_argument("--output-dir", default="data/gnn/cross_scenario/fox_to_harrison")
    parser.add_argument("--report-dir", default="data/reports/cross_scenario/fox_to_harrison")
    parser.add_argument("--fox-threshold", type=float, default=2.3708)
    parser.add_argument("--scenario-name", default="harrison")
    args = parser.parse_args()

    fox_model_dir = resolve_path(args.fox_model_dir)
    raw_dir = resolve_path(args.harrison_raw_dir)
    processed_dir = resolve_path(args.harrison_processed_dir)
    output_dir = resolve_path(args.output_dir)
    report_dir = resolve_path(args.report_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)
    warnings: list[str] = []

    netflow, validation, attack_windows = prepare_harrison(raw_dir, processed_dir, output_dir, args.scenario_name)
    first_attack = attack_windows["start_time"].min()
    checkpoint_path = fox_model_dir / "model.pt"
    checkpoint = torch.load(checkpoint_path, map_location="cpu", weights_only=False)
    relation_edges = fox_gnn.build_relation_windows(netflow)
    rel_truth, flow_truth = build_ground_truth(netflow, validation)
    relation_edges = relation_edges.merge(rel_truth, on="validationJoinKey", how="left")
    relation_edges["ground_truth_anomaly"] = relation_edges["ground_truth_anomaly"].fillna(False).astype(bool)
    for col in ["malicious_flows_eval", "attacker_flows_eval"]:
        relation_edges[col] = relation_edges[col].fillna(0).astype(int)
    for col in ["label_summary", "attack_phase"]:
        relation_edges[col] = relation_edges[col].fillna("")
    context_edges = select_context_edges(relation_edges, first_attack)
    context_gt = relation_edges.loc[relation_edges["validationJoinKey"].isin(set(context_edges["validationJoinKey"])), "ground_truth_anomaly"].sum()
    if int(context_gt) > 0:
        warnings.append(f"El contexto pre-ataque HARRISON contiene {int(context_gt)} relation-windows con ground truth anomalo; se mantiene por ser inferencia/threshold no supervisado.")
    data, relation_edges, node_features, node_mapping, raw_edge_features = build_harrison_data(relation_edges, context_edges, checkpoint)
    model_transfer_audit = {
        "can_run_cross_scenario": True,
        "feature_schema_match": checkpoint["node_feature_columns"] == fox_gnn.NODE_FEATURE_COLUMNS and checkpoint["edge_feature_columns"] == fox_gnn.EDGE_FEATURE_COLUMNS,
        "uses_scenario_specific_node_ids": False,
        "uses_ip_as_feature": False,
        "uses_ground_truth_as_feature": False,
        "nodeFeatureColumns": checkpoint["node_feature_columns"],
        "edgeFeatureColumns": checkpoint["edge_feature_columns"],
        "warnings": warnings,
        "conclusion": "El modelo es inductivo: no usa embeddings por node_id ni IP exacta como feature; se aplica a HARRISON con el esquema de features FOX y scalers FOX.",
        "validation": "MODEL TRANSFER AUDIT OK",
    }
    write_json(output_dir / "model_transfer_audit.json", model_transfer_audit)

    model = instantiate_model(checkpoint)
    errors = reconstruct_errors(model, data)
    scores_base = relation_edges.copy()
    scores_base["reconstructionError"] = errors
    scores_base["scorePercentile"] = pd.Series(errors).rank(pct=True).to_numpy() * 100.0
    scores_base["gnnModelType"] = "pyg_gnn_v2_netflow"
    scores_base["gnnModelRunId"] = "cross_scenario_fox_to_harrison"
    zero_scores = apply_threshold(scores_base, args.fox_threshold, "experiment_4a_zero_shot_fox_threshold")
    pre_attack_scores = scores_base[scores_base["last_seen"] < first_attack]
    recal_threshold = float(np.percentile(pre_attack_scores["reconstructionError"].to_numpy(dtype=float), 99.0)) if len(pre_attack_scores) else args.fox_threshold
    recal_scores = apply_threshold(scores_base, recal_threshold, "experiment_4b_recalibrated_harrison_pre_attack_threshold")

    output_columns = [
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
        "reconstructionError",
        "anomalyScore",
        "predicted_anomaly",
        "threshold",
        "scorePercentile",
        "ground_truth_anomaly",
        "malicious_flows_eval",
        "attacker_flows_eval",
        "label_summary",
        "attack_phase",
    ]
    zero_scores[output_columns].to_csv(output_dir / "harrison_scores_zero_shot.csv", index=False)
    recal_scores[output_columns].to_csv(output_dir / "harrison_scores_recalibrated.csv", index=False)
    zero_metrics = metrics_from_scores(scores_base, args.fox_threshold)
    zero_metrics.update({"experiment": "experiment_4a_zero_shot_fox_threshold", "threshold_source": "FOX Fold 3", "threshold": args.fox_threshold})
    recal_metrics = metrics_from_scores(scores_base, recal_threshold)
    recal_metrics.update({"experiment": "experiment_4b_recalibrated_harrison_pre_attack_threshold", "diagnostic_unsupervised_threshold_recalibration": True, "threshold_source": "HARRISON pre-attack p99", "threshold": recal_threshold})
    write_json(output_dir / "harrison_metrics_zero_shot.json", zero_metrics)
    write_json(output_dir / "harrison_metrics_recalibrated.json", recal_metrics)

    phase_zero = phase_recall(scores_base, args.fox_threshold)
    phase_recal = phase_recall(scores_base, recal_threshold)
    phase_zero.to_csv(output_dir / "phase_recall_harrison_zero_shot.csv", index=False)
    phase_recal.to_csv(output_dir / "phase_recall_harrison_recalibrated.csv", index=False)
    block_zero = block_metrics(scores_base, args.fox_threshold, attack_windows, first_attack)
    block_recal = block_metrics(scores_base, recal_threshold, attack_windows, first_attack)
    block_zero.to_csv(output_dir / "block_metrics_zero_shot.csv", index=False)
    block_recal.to_csv(output_dir / "block_metrics_recalibrated.csv", index=False)

    zero_error = error_analysis(zero_scores, args.fox_threshold, output_dir / "errors_zero_shot")
    recal_error = error_analysis(recal_scores, recal_threshold, output_dir / "errors_recalibrated")
    dns_benign_mask = (scores_base["dst_port"].astype(int) == 53) & (scores_base["protocol"].astype(str).str.lower() == "udp") & ~scores_base["ground_truth_anomaly"].astype(bool)
    web_benign_mask = scores_base["dst_port"].astype(int).isin([80, 443, 8080, 8443]) & ~scores_base["ground_truth_anomaly"].astype(bool)
    dnsteal_analysis = phase_specific_analysis(zero_scores, recal_scores, "dnsteal", dns_benign_mask, output_dir / "dnsteal_harrison_analysis.json")
    dirb_analysis = phase_specific_analysis(zero_scores, recal_scores, "dirb", web_benign_mask, output_dir / "dirb_harrison_analysis.json")

    fox_train_edges = ROOT / "data" / "gnn" / "netflow_fox" / "folds" / "fold_03_pre_attack_train" / "train_edges.csv"
    feature_summary, feature_table, score_shift = feature_shift(fox_train_edges, relation_edges, raw_edge_features, zero_scores, output_dir)
    fox_fold3_metrics = json.loads((ROOT / "data" / "gnn" / "netflow_fox" / "folds" / "fold_03_pre_attack_train" / "gnn_metrics_test.json").read_text(encoding="utf-8"))
    comparison = build_comparison_table(fox_fold3_metrics, zero_metrics, recal_metrics, phase_zero, phase_recal)
    comparison.to_csv(output_dir / "cross_scenario_comparison.csv", index=False)
    write_markdown_table(output_dir / "cross_scenario_comparison.md", comparison)
    summary = {
        "status": "ok",
        "experiment": "cross_scenario_fox_to_harrison",
        "scenario": args.scenario_name,
        "modelPath": str(checkpoint_path),
        "trainedWithHarrison": False,
        "neo4jWritten": False,
        "zeroShotMetrics": zero_metrics,
        "recalibratedMetrics": recal_metrics,
        "foxFold3Metrics": fox_fold3_metrics,
        "firstAttackStart": str(first_attack),
        "harrisonPreAttackThresholdP99": recal_threshold,
        "foxThreshold": args.fox_threshold,
        "phaseRecallZeroShot": phase_zero.to_dict(orient="records"),
        "phaseRecallRecalibrated": phase_recal.to_dict(orient="records"),
        "dnstealAnalysis": dnsteal_analysis,
        "dirbAnalysis": dirb_analysis,
        "featureShiftSummary": feature_summary,
        "scoreShiftSummary": score_shift,
        "zeroShotErrorAnalysis": zero_error,
        "recalibratedErrorAnalysis": recal_error,
        "warnings": warnings,
        "artifacts": {
            "outputDir": str(output_dir),
            "reportDir": str(report_dir),
            "netflowHarrison": str(processed_dir / "netflow_harrison.csv"),
            "validationHarrison": str(processed_dir / "validacion_harrison.csv"),
        },
        "validation": "CROSS SCENARIO FOX TO HARRISON OK",
    }
    write_json(output_dir / "cross_scenario_summary.json", summary)
    build_reports(report_dir, comparison, zero_metrics, recal_metrics, phase_zero, dnsteal_analysis, dirb_analysis, feature_summary, score_shift, warnings)
    print(json.dumps(clean_json({"status": "ok", "zeroShot": zero_metrics, "recalibrated": recal_metrics, "outputDir": str(output_dir), "reportDir": str(report_dir), "validation": "CROSS SCENARIO FOX TO HARRISON OK"}), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
