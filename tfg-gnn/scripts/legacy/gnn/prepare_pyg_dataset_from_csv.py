from pathlib import Path
import json
import math
import random
import sys

import numpy as np
import pandas as pd

try:
    import torch
    from torch_geometric.data import Data
except ModuleNotFoundError as exc:
    torch = None
    Data = None
    TORCH_GEOMETRIC_IMPORT_ERROR = exc
else:
    TORCH_GEOMETRIC_IMPORT_ERROR = None


ROOT = Path(__file__).resolve().parents[3]
GRAPH_DIR = ROOT / "data" / "gnn" / "fox_graph"
PYG_DIR = GRAPH_DIR / "pyg"

NODES_CSV = GRAPH_DIR / "gnn_nodes.csv"
TRAIN_EDGES_CSV = GRAPH_DIR / "gnn_train_edges.csv"
INFERENCE_EDGES_CSV = GRAPH_DIR / "gnn_inference_edges.csv"

PYG_DATA_PT = PYG_DIR / "pyg_data.pt"
PYG_DATASET_SUMMARY_JSON = PYG_DIR / "pyg_dataset_summary.json"
PYG_NODE_MAPPING_JSON = PYG_DIR / "pyg_node_mapping.json"
PYG_EDGE_MAPPING_JSON = PYG_DIR / "pyg_edge_mapping.json"
PYG_FEATURE_CONFIG_JSON = PYG_DIR / "pyg_feature_config.json"

SEED = 42
VALIDATION_FRACTION = 0.2

EDGE_FEATURE_COLUMNS = [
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

NODE_FEATURE_COLUMNS = [
    "isDevice",
    "isService",
    "degreeTrainClean",
    "inDegreeTrainClean",
    "outDegreeTrainClean",
    "logDegreeTrainClean",
    "aggregateFlowsTrainClean",
    "aggregateBytesTrainClean",
    "aggregatePacketsTrainClean",
    "logAggregateFlowsTrainClean",
    "logAggregateBytesTrainClean",
    "logAggregatePacketsTrainClean",
    "uniqueNeighborsTrainClean",
    "logUniqueNeighborsTrainClean",
    "servicePort",
    "serviceProtoCode",
]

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


def ensure_pyg_available():
    if TORCH_GEOMETRIC_IMPORT_ERROR is not None:
        raise RuntimeError(
            "No se puede preparar el dataset PyG porque falta PyTorch Geometric "
            f"o PyTorch: {TORCH_GEOMETRIC_IMPORT_ERROR}"
        )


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


def proto_to_code(value):
    text = str(value or "").strip().lower()
    if text in {"tcp", "6"}:
        return 6.0
    if text in {"udp", "17"}:
        return 17.0
    return 0.0


def validate_required_files():
    missing = [
        str(path)
        for path in [NODES_CSV, TRAIN_EDGES_CSV, INFERENCE_EDGES_CSV]
        if not path.exists()
    ]
    if missing:
        raise FileNotFoundError(f"Faltan CSVs para preparar PyG: {missing}")


def standardize(array, feature_names, fit_name):
    values = array.astype(np.float32)
    mean = values.mean(axis=0)
    std = values.std(axis=0)
    zero_std = [
        feature_names[idx]
        for idx, value in enumerate(std)
        if float(value) == 0.0
    ]
    safe_std = std.copy()
    safe_std[safe_std == 0.0] = 1.0
    scaled = (values - mean) / safe_std
    if not np.isfinite(scaled).all():
        raise RuntimeError(f"La matriz normalizada {fit_name} contiene NaN o infinitos.")
    return scaled.astype(np.float32), {
        "method": "standard_score",
        "fit_on": fit_name,
        "feature_columns": feature_names,
        "mean": {name: float(mean[idx]) for idx, name in enumerate(feature_names)},
        "std": {name: float(safe_std[idx]) for idx, name in enumerate(feature_names)},
        "zero_std_columns": zero_std,
    }


def apply_scaler(array, feature_names, scaler, label):
    mean = np.array([float(scaler["mean"][name]) for name in feature_names], dtype=np.float32)
    std = np.array([float(scaler["std"][name]) for name in feature_names], dtype=np.float32)
    std[std == 0.0] = 1.0
    scaled = (array.astype(np.float32) - mean) / std
    if not np.isfinite(scaled).all():
        raise RuntimeError(f"La matriz normalizada {label} contiene NaN o infinitos.")
    return scaled.astype(np.float32)


def build_node_mapping(nodes_df):
    node_ids = nodes_df["nodeId"].astype(str).tolist()
    if len(node_ids) != len(set(node_ids)):
        raise RuntimeError("gnn_nodes.csv contiene nodeId duplicados.")
    return {node_id: idx for idx, node_id in enumerate(node_ids)}


def edge_index_from_df(edges_df, node_to_idx, label):
    missing_src = sorted(set(edges_df["srcNodeId"].astype(str)) - set(node_to_idx))
    missing_dst = sorted(set(edges_df["dstNodeId"].astype(str)) - set(node_to_idx))
    if missing_src or missing_dst:
        raise RuntimeError(
            f"{label} contiene nodos no presentes en gnn_nodes.csv. "
            f"missing_src={missing_src[:5]}, missing_dst={missing_dst[:5]}"
        )
    src = edges_df["srcNodeId"].astype(str).map(node_to_idx).to_numpy(dtype=np.int64)
    dst = edges_df["dstNodeId"].astype(str).map(node_to_idx).to_numpy(dtype=np.int64)
    return np.vstack([src, dst])


def make_bidirectional(edge_index):
    reverse = edge_index[[1, 0], :]
    return np.concatenate([edge_index, reverse], axis=1)


def build_node_features(nodes_df, train_edges_df, node_to_idx):
    node_count = len(nodes_df)
    features = np.zeros((node_count, len(NODE_FEATURE_COLUMNS)), dtype=np.float32)
    unique_neighbors = [set() for _ in range(node_count)]

    node_type = nodes_df["nodeType"].fillna("").astype(str).str.lower()
    features[:, NODE_FEATURE_COLUMNS.index("isDevice")] = (node_type == "device").astype(float)
    features[:, NODE_FEATURE_COLUMNS.index("isService")] = (node_type == "service").astype(float)

    service_mask = node_type == "service"
    service_ports = pd.to_numeric(nodes_df.get("port", 0), errors="coerce").fillna(0).astype(float)
    service_proto = nodes_df.get("proto", "").apply(proto_to_code)
    features[:, NODE_FEATURE_COLUMNS.index("servicePort")] = np.where(service_mask, service_ports, 0.0)
    features[:, NODE_FEATURE_COLUMNS.index("serviceProtoCode")] = np.where(service_mask, service_proto, 0.0)

    idx_degree = NODE_FEATURE_COLUMNS.index("degreeTrainClean")
    idx_in_degree = NODE_FEATURE_COLUMNS.index("inDegreeTrainClean")
    idx_out_degree = NODE_FEATURE_COLUMNS.index("outDegreeTrainClean")
    idx_flows = NODE_FEATURE_COLUMNS.index("aggregateFlowsTrainClean")
    idx_bytes = NODE_FEATURE_COLUMNS.index("aggregateBytesTrainClean")
    idx_packets = NODE_FEATURE_COLUMNS.index("aggregatePacketsTrainClean")

    for row in train_edges_df.itertuples(index=False):
        src = node_to_idx[str(row.srcNodeId)]
        dst = node_to_idx[str(row.dstNodeId)]
        flows = float(getattr(row, "flows", 0.0) or 0.0)
        total_bytes = float(getattr(row, "totalBytes", 0.0) or 0.0)
        total_packets = float(getattr(row, "totalPackets", 0.0) or 0.0)

        features[src, idx_degree] += 1.0
        features[dst, idx_degree] += 1.0
        features[src, idx_out_degree] += 1.0
        features[dst, idx_in_degree] += 1.0

        features[src, idx_flows] += flows
        features[dst, idx_flows] += flows
        features[src, idx_bytes] += total_bytes
        features[dst, idx_bytes] += total_bytes
        features[src, idx_packets] += total_packets
        features[dst, idx_packets] += total_packets

        unique_neighbors[src].add(dst)
        unique_neighbors[dst].add(src)

    features[:, NODE_FEATURE_COLUMNS.index("logDegreeTrainClean")] = np.log1p(features[:, idx_degree])
    features[:, NODE_FEATURE_COLUMNS.index("logAggregateFlowsTrainClean")] = np.log1p(features[:, idx_flows])
    features[:, NODE_FEATURE_COLUMNS.index("logAggregateBytesTrainClean")] = np.log1p(features[:, idx_bytes])
    features[:, NODE_FEATURE_COLUMNS.index("logAggregatePacketsTrainClean")] = np.log1p(features[:, idx_packets])

    unique_counts = np.array([len(values) for values in unique_neighbors], dtype=np.float32)
    features[:, NODE_FEATURE_COLUMNS.index("uniqueNeighborsTrainClean")] = unique_counts
    features[:, NODE_FEATURE_COLUMNS.index("logUniqueNeighborsTrainClean")] = np.log1p(unique_counts)

    return features


def load_edge_features(edges_df, label):
    missing = [column for column in EDGE_FEATURE_COLUMNS if column not in edges_df.columns]
    if missing:
        raise RuntimeError(f"Faltan features de arista en {label}: {missing}")
    feature_df = edges_df[EDGE_FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce")
    values = feature_df.to_numpy(dtype=np.float32)
    if not np.isfinite(values).all():
        raise RuntimeError(f"{label} contiene NaN o infinitos en edge_attr.")
    return values


def split_train_validation(edge_count):
    rng = np.random.default_rng(SEED)
    indices = np.arange(edge_count)
    rng.shuffle(indices)
    validation_size = max(1, int(edge_count * VALIDATION_FRACTION))
    validation_indices = np.sort(indices[:validation_size])
    train_indices = np.sort(indices[validation_size:])
    if len(train_indices) == 0:
        raise RuntimeError("No quedan aristas de entrenamiento tras el split PyG.")
    return train_indices, validation_indices


def compact_edge_records(edges_df, indices=None):
    source = edges_df if indices is None else edges_df.iloc[indices]
    columns = [
        "edgeId",
        "windowId",
        "srcNodeId",
        "dstNodeId",
        "srcIp",
        "dstIp",
        "serviceId",
        "dstPort",
        "proto",
    ]
    available = [column for column in columns if column in source.columns]
    records = source[available].reset_index(drop=True).to_dict(orient="records")
    for idx, record in enumerate(records):
        record["edgeIndex"] = int(idx)
    return records


def validate_forbidden_features():
    used = sorted((set(NODE_FEATURE_COLUMNS) | set(EDGE_FEATURE_COLUMNS)) & set(FORBIDDEN_FEATURE_COLUMNS))
    if used:
        raise RuntimeError(f"Features prohibidas usadas en PyG: {used}")
    return used


def prepare_pyg_dataset():
    ensure_pyg_available()
    validate_required_files()
    random.seed(SEED)
    np.random.seed(SEED)
    torch.manual_seed(SEED)

    nodes_df = pd.read_csv(NODES_CSV)
    train_edges_df = pd.read_csv(TRAIN_EDGES_CSV)
    inference_edges_df = pd.read_csv(INFERENCE_EDGES_CSV)

    node_to_idx = build_node_mapping(nodes_df)
    train_score_edge_index = edge_index_from_df(train_edges_df, node_to_idx, "gnn_train_edges.csv")
    inference_score_edge_index = edge_index_from_df(inference_edges_df, node_to_idx, "gnn_inference_edges.csv")

    train_indices, validation_indices = split_train_validation(len(train_edges_df))
    fit_train_edges_df = train_edges_df.iloc[train_indices]

    node_features_raw = build_node_features(nodes_df, train_edges_df, node_to_idx)
    node_features, node_scaler = standardize(
        node_features_raw,
        NODE_FEATURE_COLUMNS,
        "gnn_nodes.csv + clean training edge aggregates",
    )

    train_edge_features_raw = load_edge_features(train_edges_df, "gnn_train_edges.csv")
    inference_edge_features_raw = load_edge_features(inference_edges_df, "gnn_inference_edges.csv")
    fit_edge_features_raw = train_edge_features_raw[train_indices]
    _fit_scaled, edge_scaler = standardize(
        fit_edge_features_raw,
        EDGE_FEATURE_COLUMNS,
        "gnn_train_edges.csv train split only",
    )
    train_edge_features = apply_scaler(
        train_edge_features_raw,
        EDGE_FEATURE_COLUMNS,
        edge_scaler,
        "gnn_train_edges.csv",
    )
    inference_edge_features = apply_scaler(
        inference_edge_features_raw,
        EDGE_FEATURE_COLUMNS,
        edge_scaler,
        "gnn_inference_edges.csv",
    )

    full_edge_index = make_bidirectional(inference_score_edge_index)
    clean_message_edge_index = make_bidirectional(train_score_edge_index)
    train_message_edge_index = make_bidirectional(train_score_edge_index[:, train_indices])

    inference_edge_ids = inference_edges_df["edgeId"].astype(str).tolist()
    inference_edge_id_to_idx = {edge_id: idx for idx, edge_id in enumerate(inference_edge_ids)}
    train_edge_ids = train_edges_df["edgeId"].astype(str).tolist()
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

    data = Data(
        x=torch.tensor(node_features, dtype=torch.float32),
        edge_index=torch.tensor(clean_message_edge_index, dtype=torch.long),
        full_edge_index=torch.tensor(full_edge_index, dtype=torch.long),
        clean_message_edge_index=torch.tensor(clean_message_edge_index, dtype=torch.long),
        train_message_edge_index=torch.tensor(train_message_edge_index, dtype=torch.long),
        train_score_edge_index=torch.tensor(train_score_edge_index[:, train_indices], dtype=torch.long),
        val_score_edge_index=torch.tensor(train_score_edge_index[:, validation_indices], dtype=torch.long),
        all_clean_score_edge_index=torch.tensor(train_score_edge_index, dtype=torch.long),
        inference_score_edge_index=torch.tensor(inference_score_edge_index, dtype=torch.long),
        train_edge_attr=torch.tensor(train_edge_features[train_indices], dtype=torch.float32),
        val_edge_attr=torch.tensor(train_edge_features[validation_indices], dtype=torch.float32),
        all_clean_edge_attr=torch.tensor(train_edge_features, dtype=torch.float32),
        inference_edge_attr=torch.tensor(inference_edge_features, dtype=torch.float32),
        train_edge_mask=torch.tensor(train_mask, dtype=torch.bool),
        val_edge_mask=torch.tensor(val_mask, dtype=torch.bool),
    )

    PYG_DIR.mkdir(parents=True, exist_ok=True)
    torch.save(data, PYG_DATA_PT)

    forbidden_used = validate_forbidden_features()
    feature_config = {
        "status": "ok",
        "seed": SEED,
        "validation_fraction": VALIDATION_FRACTION,
        "node_feature_columns": NODE_FEATURE_COLUMNS,
        "edge_feature_columns": EDGE_FEATURE_COLUMNS,
        "forbidden_feature_columns": FORBIDDEN_FEATURE_COLUMNS,
        "forbidden_feature_columns_used": forbidden_used,
        "node_feature_scaler": node_scaler,
        "edge_feature_scaler": edge_scaler,
        "notes": [
            "Labels, fases, attacker, malicious, roles, scope y serviceKind no se usan como features.",
            "Las etiquetas de evaluación permanecen solo en CSVs/mappings para reporting externo.",
        ],
    }
    write_json(PYG_FEATURE_CONFIG_JSON, feature_config)

    node_mapping = {
        "node_to_idx": node_to_idx,
        "idx_to_node": nodes_df[
            ["nodeId", "nodeType", "ip", "serviceId", "port", "proto"]
        ].fillna("").to_dict(orient="records"),
    }
    write_json(PYG_NODE_MAPPING_JSON, node_mapping)

    edge_mapping = {
        "train_edges": compact_edge_records(train_edges_df),
        "train_split_indices": [int(value) for value in train_indices.tolist()],
        "validation_split_indices": [int(value) for value in validation_indices.tolist()],
        "inference_edges": compact_edge_records(inference_edges_df),
    }
    write_json(PYG_EDGE_MAPPING_JSON, edge_mapping)

    summary = {
        "status": "ok",
        "step": "prepare_pyg_dataset_from_csv",
        "outputDir": str(PYG_DIR),
        "totalNodes": int(len(nodes_df)),
        "deviceNodes": int((nodes_df["nodeType"] == "Device").sum()),
        "serviceNodes": int((nodes_df["nodeType"] == "Service").sum()),
        "trainEdges": int(len(train_indices)),
        "valEdges": int(len(validation_indices)),
        "cleanEdgesTotal": int(len(train_edges_df)),
        "inferenceEdges": int(len(inference_edges_df)),
        "messagePassingEdgesTrain": int(train_message_edge_index.shape[1]),
        "messagePassingEdgesClean": int(clean_message_edge_index.shape[1]),
        "messagePassingEdgesInference": int(full_edge_index.shape[1]),
        "nodeFeatureDim": int(len(NODE_FEATURE_COLUMNS)),
        "edgeFeatureDim": int(len(EDGE_FEATURE_COLUMNS)),
        "nodeFeatures": NODE_FEATURE_COLUMNS,
        "edgeFeatures": EDGE_FEATURE_COLUMNS,
        "usesTorchGeometricData": True,
        "usesPytorchGeometric": True,
        "hasEdgeIndex": True,
        "hasX": True,
        "hasEdgeAttr": True,
        "hasMessagePassingReadyGraph": True,
        "forbiddenFeatureColumns": FORBIDDEN_FEATURE_COLUMNS,
        "forbiddenFeatureColumnsUsed": forbidden_used,
        "artifacts": {
            "pyg_data": file_info(PYG_DATA_PT),
            "pyg_dataset_summary": {
                "path": str(PYG_DATASET_SUMMARY_JSON),
                "exists": False,
                "size_bytes": 0,
            },
            "pyg_node_mapping": file_info(PYG_NODE_MAPPING_JSON),
            "pyg_edge_mapping": file_info(PYG_EDGE_MAPPING_JSON),
            "pyg_feature_config": file_info(PYG_FEATURE_CONFIG_JSON),
        },
        "validation": "PYG DATASET OK",
    }
    write_json(PYG_DATASET_SUMMARY_JSON, summary)
    summary["artifacts"]["pyg_dataset_summary"] = file_info(PYG_DATASET_SUMMARY_JSON)
    write_json(PYG_DATASET_SUMMARY_JSON, summary)
    return summary


def main():
    try:
        summary = prepare_pyg_dataset()
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    except Exception as exc:
        payload = {
            "status": "error",
            "step": "prepare_pyg_dataset_from_csv",
            "message": str(exc),
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
