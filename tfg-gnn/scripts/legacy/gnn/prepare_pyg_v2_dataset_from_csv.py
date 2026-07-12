from __future__ import annotations

import json
import random
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import torch

PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    from torch_geometric.data import Data
except Exception as exc:  # pragma: no cover - handled at runtime in container
    Data = None
    PYG_IMPORT_ERROR = exc
else:
    PYG_IMPORT_ERROR = None

from scripts.legacy.gnn.prepare_pyg_dataset_from_csv import (
    EDGE_FEATURE_COLUMNS,
    FORBIDDEN_FEATURE_COLUMNS,
    GRAPH_DIR,
    INFERENCE_EDGES_CSV,
    NODES_CSV,
    ROOT,
    SEED,
    TRAIN_EDGES_CSV,
    VALIDATION_FRACTION,
    apply_scaler,
    build_node_mapping,
    compact_edge_records,
    edge_index_from_df,
    file_info,
    load_edge_features,
    split_train_validation,
    standardize,
    write_json,
)


PYG_V2_DIR = GRAPH_DIR / "pyg_v2"
PYG_V2_DATA_PT = PYG_V2_DIR / "pyg_data_v2.pt"
PYG_V2_DATASET_SUMMARY_JSON = PYG_V2_DIR / "pyg_dataset_v2_summary.json"
PYG_V2_NODE_MAPPING_JSON = PYG_V2_DIR / "pyg_node_mapping_v2.json"
PYG_V2_EDGE_MAPPING_JSON = PYG_V2_DIR / "pyg_edge_mapping_v2.json"
PYG_V2_FEATURE_CONFIG_JSON = PYG_V2_DIR / "pyg_feature_config_v2.json"


NODE_FEATURE_COLUMNS_V2 = [
    "isDevice",
    "isService",
    "cleanTrainDegree",
    "cleanTrainInDegree",
    "cleanTrainOutDegree",
    "logCleanTrainDegree",
    "cleanTrainFlows",
    "cleanTrainBytes",
    "cleanTrainPackets",
    "logCleanTrainFlows",
    "logCleanTrainBytes",
    "logCleanTrainPackets",
    "cleanTrainUniqueNeighbors",
    "logCleanTrainUniqueNeighbors",
    "servicePort",
    "serviceProtoCode",
]


def ensure_pyg_available() -> None:
    if Data is None:
        raise RuntimeError(f"PyTorch Geometric no esta disponible: {PYG_IMPORT_ERROR!r}")


def validate_required_files() -> None:
    missing = [str(path) for path in [NODES_CSV, TRAIN_EDGES_CSV, INFERENCE_EDGES_CSV] if not path.exists()]
    if missing:
        raise FileNotFoundError(f"Faltan entradas para dataset PyG v2: {missing}")


def proto_to_code(value) -> float:
    text = str(value or "").strip().lower()
    if text in {"tcp", "6"}:
        return 6.0
    if text in {"udp", "17"}:
        return 17.0
    if text in {"icmp", "1"}:
        return 1.0
    try:
        return float(text)
    except ValueError:
        return 0.0


def make_bidirectional_with_attr(edge_index: np.ndarray, edge_attr: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    reverse_index = edge_index[[1, 0], :]
    bidirectional_index = np.concatenate([edge_index, reverse_index], axis=1)
    bidirectional_attr = np.concatenate([edge_attr, edge_attr], axis=0)
    return bidirectional_index, bidirectional_attr


def build_node_features_v2(nodes_df: pd.DataFrame, clean_train_edges_df: pd.DataFrame, node_to_idx: dict[str, int]) -> np.ndarray:
    node_count = len(nodes_df)
    features = np.zeros((node_count, len(NODE_FEATURE_COLUMNS_V2)), dtype=np.float32)
    node_type = nodes_df["nodeType"].astype(str).str.lower()
    service_mask = node_type == "service"

    features[:, NODE_FEATURE_COLUMNS_V2.index("isDevice")] = (node_type == "device").astype(float)
    features[:, NODE_FEATURE_COLUMNS_V2.index("isService")] = service_mask.astype(float)
    service_ports = pd.to_numeric(nodes_df.get("port", 0), errors="coerce").fillna(0).to_numpy(dtype=np.float32)
    service_proto = nodes_df.get("proto", "").apply(proto_to_code).to_numpy(dtype=np.float32)
    features[:, NODE_FEATURE_COLUMNS_V2.index("servicePort")] = np.where(service_mask, service_ports, 0.0)
    features[:, NODE_FEATURE_COLUMNS_V2.index("serviceProtoCode")] = np.where(service_mask, service_proto, 0.0)

    idx_degree = NODE_FEATURE_COLUMNS_V2.index("cleanTrainDegree")
    idx_in_degree = NODE_FEATURE_COLUMNS_V2.index("cleanTrainInDegree")
    idx_out_degree = NODE_FEATURE_COLUMNS_V2.index("cleanTrainOutDegree")
    idx_flows = NODE_FEATURE_COLUMNS_V2.index("cleanTrainFlows")
    idx_bytes = NODE_FEATURE_COLUMNS_V2.index("cleanTrainBytes")
    idx_packets = NODE_FEATURE_COLUMNS_V2.index("cleanTrainPackets")
    neighbors: list[set[int]] = [set() for _ in range(node_count)]

    for row in clean_train_edges_df.itertuples(index=False):
        src = node_to_idx.get(str(row.srcNodeId))
        dst = node_to_idx.get(str(row.dstNodeId))
        if src is None or dst is None:
            continue
        flows = float(getattr(row, "flows", 0) or 0)
        bytes_ = float(getattr(row, "totalBytes", 0) or 0)
        packets = float(getattr(row, "totalPackets", 0) or 0)

        features[src, idx_degree] += 1.0
        features[dst, idx_degree] += 1.0
        features[src, idx_out_degree] += 1.0
        features[dst, idx_in_degree] += 1.0

        features[src, idx_flows] += flows
        features[dst, idx_flows] += flows
        features[src, idx_bytes] += bytes_
        features[dst, idx_bytes] += bytes_
        features[src, idx_packets] += packets
        features[dst, idx_packets] += packets

        neighbors[src].add(dst)
        neighbors[dst].add(src)

    features[:, NODE_FEATURE_COLUMNS_V2.index("logCleanTrainDegree")] = np.log1p(features[:, idx_degree])
    features[:, NODE_FEATURE_COLUMNS_V2.index("logCleanTrainFlows")] = np.log1p(features[:, idx_flows])
    features[:, NODE_FEATURE_COLUMNS_V2.index("logCleanTrainBytes")] = np.log1p(features[:, idx_bytes])
    features[:, NODE_FEATURE_COLUMNS_V2.index("logCleanTrainPackets")] = np.log1p(features[:, idx_packets])
    unique_counts = np.array([len(values) for values in neighbors], dtype=np.float32)
    features[:, NODE_FEATURE_COLUMNS_V2.index("cleanTrainUniqueNeighbors")] = unique_counts
    features[:, NODE_FEATURE_COLUMNS_V2.index("logCleanTrainUniqueNeighbors")] = np.log1p(unique_counts)
    return features


def validate_forbidden_features() -> list[str]:
    used = sorted((set(NODE_FEATURE_COLUMNS_V2) | set(EDGE_FEATURE_COLUMNS)) & set(FORBIDDEN_FEATURE_COLUMNS))
    if used:
        raise RuntimeError(f"Features prohibidas usadas en dataset PyG v2: {used}")
    return used


def prepare_pyg_v2_dataset() -> dict:
    ensure_pyg_available()
    validate_required_files()
    random.seed(SEED)
    np.random.seed(SEED)
    torch.manual_seed(SEED)

    nodes_df = pd.read_csv(NODES_CSV)
    train_edges_df = pd.read_csv(TRAIN_EDGES_CSV)
    inference_edges_df = pd.read_csv(INFERENCE_EDGES_CSV)

    node_to_idx = build_node_mapping(nodes_df)
    all_clean_score_edge_index = edge_index_from_df(train_edges_df, node_to_idx, "gnn_train_edges.csv")
    inference_score_edge_index = edge_index_from_df(inference_edges_df, node_to_idx, "gnn_inference_edges.csv")
    train_indices, validation_indices = split_train_validation(len(train_edges_df))
    clean_train_edges_df = train_edges_df.iloc[train_indices]

    node_features_raw = build_node_features_v2(nodes_df, clean_train_edges_df, node_to_idx)
    node_features, node_scaler = standardize(
        node_features_raw,
        NODE_FEATURE_COLUMNS_V2,
        "gnn_nodes.csv + clean train split aggregates",
    )

    train_edge_features_raw = load_edge_features(train_edges_df, "gnn_train_edges.csv")
    inference_edge_features_raw = load_edge_features(inference_edges_df, "gnn_inference_edges.csv")
    fit_edge_features_raw = train_edge_features_raw[train_indices]
    _fit_scaled, edge_scaler = standardize(
        fit_edge_features_raw,
        EDGE_FEATURE_COLUMNS,
        "gnn_train_edges.csv train split only",
    )
    train_edge_features = apply_scaler(train_edge_features_raw, EDGE_FEATURE_COLUMNS, edge_scaler, "gnn_train_edges.csv")
    inference_edge_features = apply_scaler(
        inference_edge_features_raw,
        EDGE_FEATURE_COLUMNS,
        edge_scaler,
        "gnn_inference_edges.csv",
    )

    train_score_edge_index = all_clean_score_edge_index[:, train_indices]
    val_score_edge_index = all_clean_score_edge_index[:, validation_indices]
    train_score_edge_attr = train_edge_features[train_indices]
    val_score_edge_attr = train_edge_features[validation_indices]
    message_edge_index, message_edge_attr = make_bidirectional_with_attr(train_score_edge_index, train_score_edge_attr)

    inference_edge_ids = inference_edges_df["edgeId"].astype(str).tolist()
    inference_relationship_ids = inference_edges_df.get("relationshipId", inference_edges_df["edgeId"]).astype(str).tolist()
    train_edge_ids = train_edges_df["edgeId"].astype(str).tolist()
    train_relationship_ids = train_edges_df.get("relationshipId", train_edges_df["edgeId"]).astype(str).tolist()

    inference_edge_id_to_idx = {edge_id: idx for idx, edge_id in enumerate(inference_edge_ids)}
    train_mask = np.zeros(len(inference_edges_df), dtype=bool)
    val_mask = np.zeros(len(inference_edges_df), dtype=bool)
    for local_idx in train_indices:
        inference_idx = inference_edge_id_to_idx.get(train_edge_ids[int(local_idx)])
        if inference_idx is not None:
            train_mask[inference_idx] = True
    for local_idx in validation_indices:
        inference_idx = inference_edge_id_to_idx.get(train_edge_ids[int(local_idx)])
        if inference_idx is not None:
            val_mask[inference_idx] = True

    eval_is_malicious = (
        pd.to_numeric(inference_edges_df.get("evalIsMalicious", 0), errors="coerce").fillna(0).astype(int).to_numpy()
        if "evalIsMalicious" in inference_edges_df.columns
        else np.zeros(len(inference_edges_df), dtype=int)
    )
    eval_is_attacker_related = (
        pd.to_numeric(inference_edges_df.get("evalIsAttackerRelated", 0), errors="coerce").fillna(0).astype(int).to_numpy()
        if "evalIsAttackerRelated" in inference_edges_df.columns
        else np.zeros(len(inference_edges_df), dtype=int)
    )

    data = Data(
        x=torch.tensor(node_features, dtype=torch.float32),
        edge_index=torch.tensor(message_edge_index, dtype=torch.long),
        edge_attr=torch.tensor(message_edge_attr, dtype=torch.float32),
        message_edge_index=torch.tensor(message_edge_index, dtype=torch.long),
        message_edge_attr=torch.tensor(message_edge_attr, dtype=torch.float32),
        train_score_edge_index=torch.tensor(train_score_edge_index, dtype=torch.long),
        train_score_edge_attr=torch.tensor(train_score_edge_attr, dtype=torch.float32),
        val_score_edge_index=torch.tensor(val_score_edge_index, dtype=torch.long),
        val_score_edge_attr=torch.tensor(val_score_edge_attr, dtype=torch.float32),
        all_clean_score_edge_index=torch.tensor(all_clean_score_edge_index, dtype=torch.long),
        all_clean_edge_attr=torch.tensor(train_edge_features, dtype=torch.float32),
        inference_score_edge_index=torch.tensor(inference_score_edge_index, dtype=torch.long),
        inference_score_edge_attr=torch.tensor(inference_edge_features, dtype=torch.float32),
        train_edge_mask=torch.tensor(train_mask, dtype=torch.bool),
        val_edge_mask=torch.tensor(val_mask, dtype=torch.bool),
        inference_eval_is_malicious=torch.tensor(eval_is_malicious, dtype=torch.long),
        inference_eval_is_attacker_related=torch.tensor(eval_is_attacker_related, dtype=torch.long),
    )
    data.inference_edge_ids = inference_edge_ids
    data.inference_relationship_ids = inference_relationship_ids
    data.train_edge_ids = [train_edge_ids[int(idx)] for idx in train_indices]
    data.val_edge_ids = [train_edge_ids[int(idx)] for idx in validation_indices]
    data.train_relationship_ids = [train_relationship_ids[int(idx)] for idx in train_indices]
    data.val_relationship_ids = [train_relationship_ids[int(idx)] for idx in validation_indices]

    PYG_V2_DIR.mkdir(parents=True, exist_ok=True)
    torch.save(data, PYG_V2_DATA_PT)

    forbidden_used = validate_forbidden_features()
    feature_config = {
        "status": "ok",
        "seed": SEED,
        "validation_fraction": VALIDATION_FRACTION,
        "node_feature_columns": NODE_FEATURE_COLUMNS_V2,
        "edge_feature_columns": EDGE_FEATURE_COLUMNS,
        "forbidden_feature_columns": FORBIDDEN_FEATURE_COLUMNS,
        "forbidden_feature_columns_used": forbidden_used,
        "node_feature_scaler": node_scaler,
        "edge_feature_scaler": edge_scaler,
        "message_graph_source": "clean_train_edges_only",
        "uses_clean_train_message_graph": True,
        "notes": [
            "edge_index/edge_attr corresponden solo al split limpio de entrenamiento y se duplican bidireccionalmente.",
            "train/val/inference_score_edge_* se mantienen separados para reconstruccion y scoring.",
            "Labels, fases, attacker, malicious, roles, scope y serviceKind no se usan como features.",
        ],
    }
    write_json(PYG_V2_FEATURE_CONFIG_JSON, feature_config)

    node_mapping = {
        "node_to_idx": node_to_idx,
        "idx_to_node": nodes_df[["nodeId", "nodeType", "ip", "serviceId", "port", "proto"]].fillna("").to_dict(orient="records"),
    }
    write_json(PYG_V2_NODE_MAPPING_JSON, node_mapping)

    edge_mapping = {
        "message_graph_source": "clean_train_edges_only",
        "train_edges": compact_edge_records(train_edges_df),
        "train_split_indices": [int(value) for value in train_indices.tolist()],
        "validation_split_indices": [int(value) for value in validation_indices.tolist()],
        "inference_edges": compact_edge_records(inference_edges_df),
    }
    write_json(PYG_V2_EDGE_MAPPING_JSON, edge_mapping)

    summary = {
        "status": "ok",
        "step": "prepare_pyg_v2_dataset_from_csv",
        "outputDir": str(PYG_V2_DIR),
        "totalNodes": int(len(nodes_df)),
        "deviceNodes": int((nodes_df["nodeType"] == "Device").sum()),
        "serviceNodes": int((nodes_df["nodeType"] == "Service").sum()),
        "messageEdges": int(message_edge_index.shape[1]),
        "trainScoreEdges": int(len(train_indices)),
        "valScoreEdges": int(len(validation_indices)),
        "cleanEdgesTotal": int(len(train_edges_df)),
        "inferenceEdges": int(len(inference_edges_df)),
        "nodeFeatureDim": int(len(NODE_FEATURE_COLUMNS_V2)),
        "edgeFeatureDim": int(len(EDGE_FEATURE_COLUMNS)),
        "nodeFeatures": NODE_FEATURE_COLUMNS_V2,
        "edgeFeatures": EDGE_FEATURE_COLUMNS,
        "usesTorchGeometricData": True,
        "usesPytorchGeometric": True,
        "hasEdgeIndex": True,
        "hasX": True,
        "hasEdgeAttr": True,
        "usesCleanTrainMessageGraph": True,
        "messageGraphSource": "clean_train_edges_only",
        "forbiddenFeatureColumns": FORBIDDEN_FEATURE_COLUMNS,
        "forbiddenFeatureColumnsUsed": forbidden_used,
        "artifacts": {
            "pyg_data_v2": file_info(PYG_V2_DATA_PT),
            "pyg_dataset_v2_summary": {"path": str(PYG_V2_DATASET_SUMMARY_JSON), "exists": False, "size_bytes": 0},
            "pyg_node_mapping_v2": file_info(PYG_V2_NODE_MAPPING_JSON),
            "pyg_edge_mapping_v2": file_info(PYG_V2_EDGE_MAPPING_JSON),
            "pyg_feature_config_v2": file_info(PYG_V2_FEATURE_CONFIG_JSON),
        },
        "validation": "PYG V2 DATASET OK",
    }
    write_json(PYG_V2_DATASET_SUMMARY_JSON, summary)
    summary["artifacts"]["pyg_dataset_v2_summary"] = file_info(PYG_V2_DATASET_SUMMARY_JSON)
    write_json(PYG_V2_DATASET_SUMMARY_JSON, summary)
    return summary


def main() -> None:
    try:
        summary = prepare_pyg_v2_dataset()
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except Exception as exc:
        payload = {"status": "error", "step": "prepare_pyg_v2_dataset_from_csv", "message": str(exc)}
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
