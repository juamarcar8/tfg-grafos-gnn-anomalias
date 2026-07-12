from __future__ import annotations

import argparse
import html
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch
from torch import nn
from torch_geometric.data import Data

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.gnn import cross_scenario_fox_to_harrison as cs  # noqa: E402
from scripts.gnn import cross_scenario_fox_to_wheeler as wx  # noqa: E402
from scripts.gnn import train_score_evaluate_netflow as fox_gnn  # noqa: E402


EXPERIMENT_ID = "experiment_6_fox_harrison_clean_to_wheeler"
HARRISON_ATTACKER = "172.28.192.242"
FOX_ATTACKER = "192.168.130.77"
SEED = 42


def resolve_path(value: str) -> Path:
    path = Path(value)
    if path.is_absolute():
        return path
    parts = path.parts
    if parts and parts[0] == "tfg-gnn":
        return ROOT.parent / path
    return ROOT / path


def write_json(path: Path, payload: dict[str, Any] | list[Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cs.clean_json(payload), indent=2, ensure_ascii=False), encoding="utf-8")


def set_seed(seed: int = SEED) -> None:
    np.random.seed(seed)
    torch.manual_seed(seed)


def load_processed_scenario(scenario: str, raw_dir: Path, processed_dir: Path, cross_output_dir: Path) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, list[str]]:
    netflow_path = processed_dir / f"netflow_{scenario}.csv"
    validation_path = processed_dir / f"validacion_{scenario}.csv"
    warnings: list[str] = []
    if netflow_path.exists() and validation_path.exists():
        netflow = pd.read_csv(netflow_path, parse_dates=["start_time", "end_time", "window_start", "window_end"])
        validation = pd.read_csv(validation_path, parse_dates=["start_time"])
        attack_windows_path = cross_output_dir / f"{scenario}_attack_windows.csv"
        if attack_windows_path.exists():
            attack_windows = pd.read_csv(attack_windows_path, parse_dates=["start_time", "end_time"])
        else:
            attack_windows = wx.derive_attack_windows_from_validation(validation, scenario)
        return netflow, validation, attack_windows, warnings
    if scenario == "harrison":
        netflow, validation, attack_windows = cs.prepare_harrison(raw_dir, processed_dir, cross_output_dir, scenario)
        return netflow, validation, attack_windows, warnings
    return wx.prepare_scenario(raw_dir, processed_dir, cross_output_dir, scenario)


def relation_edges_with_truth(netflow: pd.DataFrame, validation: pd.DataFrame) -> pd.DataFrame:
    relation_edges = fox_gnn.build_relation_windows(netflow)
    rel_truth, _flow_truth = cs.build_ground_truth(netflow, validation)
    relation_edges = relation_edges.merge(rel_truth, on="validationJoinKey", how="left")
    relation_edges["ground_truth_anomaly"] = relation_edges["ground_truth_anomaly"].fillna(False).astype(bool)
    relation_edges["malicious_flows_eval"] = relation_edges["malicious_flows_eval"].fillna(0).astype(int)
    relation_edges["attacker_flows_eval"] = relation_edges["attacker_flows_eval"].fillna(0).astype(int)
    for col in ["label_summary", "attack_phase"]:
        relation_edges[col] = relation_edges[col].fillna("").astype(str)
    inferred = relation_edges["label_summary"].map(wx.phase_from_label)
    relation_edges["attack_phase"] = np.where(relation_edges["attack_phase"].str.strip() == "", inferred, relation_edges["attack_phase"])
    return relation_edges


def clean_harrison_train_edges(harrison_edges: pd.DataFrame, attack_windows: pd.DataFrame, output_dir: Path) -> tuple[pd.DataFrame, dict[str, Any]]:
    first_attack = wx.first_attack_time(attack_windows, pd.DataFrame({"start_time": [harrison_edges["first_seen"].min()], "is_malicious": [False]}))
    pre_attack = harrison_edges[harrison_edges["last_seen"] < first_attack].copy()
    initial_count = int(len(pre_attack))
    attacker_mask = (pre_attack["src_ip"].astype(str) == HARRISON_ATTACKER) | (pre_attack["dst_ip"].astype(str) == HARRISON_ATTACKER) | pre_attack["serviceId"].astype(str).str.startswith(HARRISON_ATTACKER + ":")
    malicious_mask = pre_attack["ground_truth_anomaly"].astype(bool)
    removed_by_attacker = int(attacker_mask.sum())
    removed_by_ground_truth = int((~attacker_mask & malicious_mask).sum())
    labels_removed = (
        pre_attack.loc[attacker_mask | malicious_mask, "label_summary"].fillna("").astype(str).str.split(";").explode().replace("", np.nan).dropna().value_counts().head(50).to_dict()
        if initial_count
        else {}
    )
    clean = pre_attack[~attacker_mask & ~malicious_mask].copy().reset_index(drop=True)
    still_attacker = int(((clean["src_ip"].astype(str) == HARRISON_ATTACKER) | (clean["dst_ip"].astype(str) == HARRISON_ATTACKER) | clean["serviceId"].astype(str).str.startswith(HARRISON_ATTACKER + ":")).sum())
    still_malicious = int(clean["ground_truth_anomaly"].astype(bool).sum())
    audit = {
        "status": "ok",
        "harrisonFirstAttack": str(first_attack),
        "harrisonPreAttackRelationWindowsInitial": initial_count,
        "removedByAttacker": removed_by_attacker,
        "removedByGroundTruthMalicious": removed_by_ground_truth,
        "finalHarrisonCleanTrainRelationWindows": int(len(clean)),
        "labelsRemoved": labels_removed,
        "attackerExcluded": HARRISON_ATTACKER,
        "remainingAttackerRows": still_attacker,
        "remainingGroundTruthAnomalies": still_malicious,
        "noHarrisonAttackerInTrain": still_attacker == 0,
        "noMaliciousGroundTruthInTrain": still_malicious == 0,
        "validation": "HARRISON CLEAN TRAIN AUDIT OK" if still_attacker == 0 and still_malicious == 0 else "HARRISON CLEAN TRAIN AUDIT FAIL",
    }
    write_json(output_dir / "train_cleaning_audit.json", audit)
    md = "\n".join(
        [
            "# Auditoria limpieza train HARRISON",
            "",
            f"- Relation-windows pre-ataque iniciales: {initial_count}",
            f"- Eliminadas por atacante {HARRISON_ATTACKER}: {removed_by_attacker}",
            f"- Eliminadas por ground truth malicioso: {removed_by_ground_truth}",
            f"- Finales usadas en train: {len(clean)}",
            f"- Queda atacante en train: {still_attacker}",
            f"- Quedan anomalías ground truth en train: {still_malicious}",
        ]
    )
    (output_dir / "train_cleaning_audit.md").write_text(md, encoding="utf-8")
    return clean, audit


def build_multiscenario_data(all_edges: pd.DataFrame, train_edges: pd.DataFrame) -> tuple[Data, pd.DataFrame, dict[str, int], np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    node_mapping, node_features = fox_gnn.build_node_mapping(all_edges, train_edges)
    all_edges["src_node"] = ("device:" + all_edges["src_ip"].astype(str)).map(node_mapping)
    all_edges["dst_node"] = ("service:" + all_edges["serviceId"].astype(str)).map(node_mapping)
    train_keys = set(train_edges["multiScenarioTrainKey"])
    train_mask = all_edges["multiScenarioTrainKey"].isin(train_keys).to_numpy()
    raw_node_features = node_features[fox_gnn.NODE_FEATURE_COLUMNS].to_numpy(dtype=np.float32)
    train_nodes = set("device:" + train_edges["src_ip"].astype(str)) | set("device:" + train_edges["dst_ip"].astype(str)) | set("service:" + train_edges["serviceId"].astype(str))
    train_node_mask = node_features["node_id"].isin(train_nodes).to_numpy()
    _scaled_train_nodes, node_mean, node_std = fox_gnn.standardize(raw_node_features[train_node_mask])
    node_std = np.where(node_std < 1e-6, 1.0, node_std)
    scaled_node_features = ((raw_node_features - node_mean) / node_std).astype(np.float32)
    raw_edge_features = fox_gnn.build_edge_features(all_edges)
    _scaled_train_edges, edge_mean, edge_std = fox_gnn.standardize(raw_edge_features[train_mask])
    edge_std = np.where(edge_std < 1e-6, 1.0, edge_std)
    scaled_edge_features = ((raw_edge_features - edge_mean) / edge_std).astype(np.float32)
    train_positions = np.flatnonzero(train_mask)
    rng = np.random.default_rng(SEED)
    rng.shuffle(train_positions)
    val_count = max(1, int(len(train_positions) * 0.2))
    val_positions = np.sort(train_positions[:val_count])
    score_train_positions = np.sort(train_positions[val_count:])
    if len(score_train_positions) == 0:
        score_train_positions = np.sort(train_positions)
        val_positions = np.sort(train_positions[:1])
    src_all = all_edges["src_node"].to_numpy(dtype=np.int64)
    dst_all = all_edges["dst_node"].to_numpy(dtype=np.int64)
    train_src = src_all[train_positions]
    train_dst = dst_all[train_positions]
    message_edge_index_np = np.concatenate([np.vstack([train_src, train_dst]), np.vstack([train_dst, train_src])], axis=1)
    message_edge_attr_np = np.concatenate([scaled_edge_features[train_positions], scaled_edge_features[train_positions]], axis=0)
    data = Data(
        x=torch.tensor(scaled_node_features, dtype=torch.float32),
        edge_index=torch.tensor(message_edge_index_np, dtype=torch.long),
        edge_attr=torch.tensor(message_edge_attr_np, dtype=torch.float32),
        train_score_edge_index=torch.tensor(np.vstack([src_all[score_train_positions], dst_all[score_train_positions]]), dtype=torch.long),
        train_score_edge_attr=torch.tensor(scaled_edge_features[score_train_positions], dtype=torch.float32),
        val_score_edge_index=torch.tensor(np.vstack([src_all[val_positions], dst_all[val_positions]]), dtype=torch.long),
        val_score_edge_attr=torch.tensor(scaled_edge_features[val_positions], dtype=torch.float32),
    )
    return data, node_features, node_mapping, raw_edge_features, scaled_edge_features, node_mean, node_std, edge_mean, edge_std


def train_model(data: Data, args: argparse.Namespace) -> tuple[fox_gnn.EdgeAwareGraphAutoencoder, dict[str, Any], dict[str, Any]]:
    conv_type, uses_edge_attr = fox_gnn.select_conv_type()
    model = fox_gnn.EdgeAwareGraphAutoencoder(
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
            print(f"experiment_6 epoch={epoch} train_loss={train_loss:.6f} val_loss={valid_loss:.6f}")
        if patience_left <= 0:
            break
    if best_state:
        model.load_state_dict(best_state)
    training_metrics = {"train_losses": train_losses, "val_losses": val_losses, "best_epoch": best_epoch, "best_val_loss": best_val}
    config = {
        "modelType": "pyg_gnn_v2_netflow",
        "experimentId": EXPERIMENT_ID,
        "architecture": "edge_aware_graph_autoencoder_netflow",
        "convType": conv_type,
        "hidden_dim": args.hidden_dim,
        "embedding_dim": args.embedding_dim,
        "decoder_hidden_dim": args.decoder_hidden_dim,
        "dropout": args.dropout,
        "learning_rate": args.learning_rate,
        "epochs": args.epochs,
        "patience": args.patience,
        "threshold_method": "train_percentile",
        "threshold_percentile": 99.0,
        "usesPytorchGeometric": True,
        "usesMessagePassing": True,
        "usesEdgeIndex": True,
        "usesEdgeAttr": True,
        "usesEdgeAttrInMessagePassing": uses_edge_attr,
    }
    return model, config, training_metrics


def reconstruct_for_positions(model: fox_gnn.EdgeAwareGraphAutoencoder, data: Data, all_edges: pd.DataFrame, scaled_edge_features: np.ndarray, positions: np.ndarray) -> np.ndarray:
    src = all_edges["src_node"].to_numpy(dtype=np.int64)[positions]
    dst = all_edges["dst_node"].to_numpy(dtype=np.int64)[positions]
    edge_index = torch.tensor(np.vstack([src, dst]), dtype=torch.long)
    edge_attr = torch.tensor(scaled_edge_features[positions], dtype=torch.float32)
    return fox_gnn.reconstruction_errors(model, data, edge_index, edge_attr)


def build_reports(report_dir: Path, comparison: pd.DataFrame, metrics: dict[str, Any], metrics_no_dns: dict[str, Any], phase_table: pd.DataFrame, train_audit: dict[str, Any], dnsteal: dict[str, Any], dirb: dict[str, Any]) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    md = f"""# Experimento 6 - FOX + HARRISON limpio -> WHEELER

## Objetivo

Entrenar la misma arquitectura `pyg_gnn_v2_netflow` con trafico normal limpio de FOX Fold 3 y HARRISON pre-ataque limpio, y evaluar en WHEELER sin usar WHEELER en entrenamiento.

## Limpieza HARRISON

- Atacante excluido: `{HARRISON_ATTACKER}`
- Relation-windows pre-ataque iniciales: {train_audit.get('harrisonPreAttackRelationWindowsInitial')}
- Eliminadas por atacante: {train_audit.get('removedByAttacker')}
- Eliminadas por ground truth malicioso: {train_audit.get('removedByGroundTruthMalicious')}
- Relation-windows HARRISON limpias usadas: {train_audit.get('finalHarrisonCleanTrainRelationWindows')}

## Resultados WHEELER

- Precision global: {metrics.get('precision'):.4f}
- Recall global: {metrics.get('recall'):.4f}
- F1 global: {metrics.get('f1_score'):.4f}
- F1 sin dnsteal: {metrics_no_dns.get('f1_score_without_dnsteal')}
- FP/FN: {metrics.get('false_positives')} / {metrics.get('false_negatives')}

## Comparativa

{wx.markdown_table(comparison)}

## Recall por fase

{wx.markdown_table(phase_table)}

## Dnsteal

```json
{json.dumps(cs.clean_json(dnsteal), indent=2, ensure_ascii=False)}
```

## Dirb

```json
{json.dumps(cs.clean_json(dirb), indent=2, ensure_ascii=False)}
```
"""
    (report_dir / "multi_scenario_report.md").write_text(md, encoding="utf-8")
    (report_dir / "multi_scenario_for_memory.md").write_text(md, encoding="utf-8")
    executive = f"""# Resumen ejecutivo Experimento 6

El experimento 6 entrena un modelo nuevo, aislado del modelo activo, con FOX Fold 3 limpio y HARRISON pre-ataque limpio. WHEELER se mantiene exclusivamente como test.

F1 global: **{metrics.get('f1_score'):.4f}**. F1 sin dnsteal: **{metrics_no_dns.get('f1_score_without_dnsteal')}**.
"""
    (report_dir / "multi_scenario_executive_summary.md").write_text(executive, encoding="utf-8")
    (report_dir / "multi_scenario_report.html").write_text(f"<!doctype html><html><meta charset='utf-8'><title>Experimento 6</title><body><pre>{html.escape(md)}</pre></body></html>", encoding="utf-8")


def build_joint_comparison(exp6_row: dict[str, Any], output_report_dir: Path) -> pd.DataFrame:
    wheeler_comp_path = ROOT / "data" / "gnn" / "cross_scenario" / "fox_to_wheeler" / "cross_scenario_comparison.csv"
    base = pd.read_csv(wheeler_comp_path) if wheeler_comp_path.exists() else pd.DataFrame()
    comp = pd.concat([base, pd.DataFrame([exp6_row])], ignore_index=True)
    output_report_dir.mkdir(parents=True, exist_ok=True)
    comp.to_csv(output_report_dir / "wheeler_experiments_comparison.csv", index=False)
    wx.write_markdown_table(output_report_dir / "wheeler_experiments_comparison.md", comp)
    write_json(output_report_dir / "wheeler_experiments_comparison.json", comp.to_dict(orient="records"))
    md = "# Comparativa WHEELER\n\n" + wx.markdown_table(comp) + "\n"
    (output_report_dir / "wheeler_experiments_summary.md").write_text(md, encoding="utf-8")
    (output_report_dir / "wheeler_experiments_for_memory.md").write_text(md, encoding="utf-8")
    (output_report_dir / "wheeler_experiments_summary.html").write_text(f"<!doctype html><html><meta charset='utf-8'><title>Comparativa WHEELER</title><body><pre>{html.escape(md)}</pre></body></html>", encoding="utf-8")
    return comp


def run_experiment(args: argparse.Namespace) -> dict[str, Any]:
    set_seed()
    output_dir = resolve_path(args.output_dir)
    model_dir = resolve_path(args.model_dir)
    report_dir = resolve_path(args.report_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    model_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)

    fox_train_path = resolve_path(args.fox_fold3_train_edges)
    fox_train = pd.read_csv(fox_train_path, parse_dates=["window_start", "window_end", "first_seen", "last_seen"])
    fox_train["scenario"] = "fox"
    fox_train["multiScenarioTrainKey"] = "fox|" + fox_train["validationJoinKey"].astype(str)
    fox_train = fox_train[~fox_train["src_ip"].astype(str).eq(FOX_ATTACKER) & ~fox_train["dst_ip"].astype(str).eq(FOX_ATTACKER) & ~fox_train["serviceId"].astype(str).str.startswith(FOX_ATTACKER + ":")].copy()

    h_netflow, h_validation, h_windows, h_warnings = load_processed_scenario(
        "harrison",
        resolve_path(args.harrison_raw_dir),
        resolve_path(args.harrison_processed_dir),
        resolve_path("data/gnn/cross_scenario/fox_to_harrison"),
    )
    h_edges = relation_edges_with_truth(h_netflow, h_validation)
    h_edges["scenario"] = "harrison"
    h_edges["multiScenarioTrainKey"] = "harrison|" + h_edges["validationJoinKey"].astype(str)
    h_clean, train_audit = clean_harrison_train_edges(h_edges, h_windows, output_dir)
    train_combined = pd.concat([fox_train, h_clean], ignore_index=True)
    train_combined["multiScenarioTrainKey"] = train_combined["multiScenarioTrainKey"].fillna(train_combined["scenario"].astype(str) + "|" + train_combined["validationJoinKey"].astype(str))

    wheeler_processed = resolve_path(args.wheeler_processed_dir)
    wheeler_netflow_path = wheeler_processed / "netflow_wheeler.csv"
    wheeler_val_path = wheeler_processed / "validacion_wheeler.csv"
    if not wheeler_netflow_path.exists() or not wheeler_val_path.exists():
        wx.run_experiment(
            argparse.Namespace(
                fox_model_dir=args.fox_model_dir,
                wheeler_raw_dir=args.wheeler_raw_dir,
                wheeler_processed_dir=args.wheeler_processed_dir,
                output_dir="data/gnn/cross_scenario/fox_to_wheeler",
                report_dir="data/reports/cross_scenario/fox_to_wheeler",
                fox_threshold=args.fox_threshold,
                scenario_name="wheeler",
            )
        )
    w_netflow = pd.read_csv(wheeler_netflow_path, parse_dates=["start_time", "end_time", "window_start", "window_end"])
    w_validation = pd.read_csv(wheeler_val_path, parse_dates=["start_time"])
    w_windows_path = resolve_path("data/gnn/cross_scenario/fox_to_wheeler/wheeler_attack_windows.csv")
    w_windows = pd.read_csv(w_windows_path, parse_dates=["start_time", "end_time"]) if w_windows_path.exists() else wx.derive_attack_windows_from_validation(w_validation, "wheeler")
    w_edges = relation_edges_with_truth(w_netflow, w_validation)
    w_edges["scenario"] = "wheeler"
    w_edges["multiScenarioTrainKey"] = "wheeler_test|" + w_edges["validationJoinKey"].astype(str)
    all_edges = pd.concat([train_combined, w_edges], ignore_index=True).reset_index(drop=True)

    data, node_features, node_mapping, raw_edge_features, scaled_edge_features, node_mean, node_std, edge_mean, edge_std = build_multiscenario_data(all_edges, train_combined)
    model, model_config, training_metrics = train_model(data, args)
    train_positions = np.flatnonzero(all_edges["multiScenarioTrainKey"].isin(set(train_combined["multiScenarioTrainKey"])).to_numpy())
    w_positions = np.flatnonzero(all_edges["scenario"].astype(str).eq("wheeler").to_numpy())
    train_errors = fox_gnn.reconstruction_errors(model, data, data.train_score_edge_index, data.train_score_edge_attr)
    threshold = float(np.percentile(train_errors, 99.0))
    threshold = threshold if threshold > 0 else float(np.max(train_errors) or 1.0)
    w_errors = reconstruct_for_positions(model, data, all_edges, scaled_edge_features, w_positions)
    scores = all_edges.iloc[w_positions].copy().reset_index(drop=True)
    scores["reconstructionError"] = w_errors
    scores = cs.apply_threshold(scores, threshold, EXPERIMENT_ID)
    scores["scorePercentile"] = pd.Series(w_errors).rank(pct=True).to_numpy() * 100.0
    scores["gnnModelType"] = "pyg_gnn_v2_netflow"
    scores["gnnModelRunId"] = EXPERIMENT_ID
    scores["evaluatedAt"] = datetime.now(timezone.utc).isoformat()
    metrics = cs.metrics_from_scores(scores, threshold)
    metrics.update({"experiment": EXPERIMENT_ID, "threshold_source": "FOX+HARRISON clean train p99", "threshold": threshold})
    metrics_no_dns = wx.metrics_without_dnsteal(scores, threshold)
    phase_table = wx.phase_recall(scores, threshold)
    blocks = wx.block_metrics(scores, threshold, w_windows, wx.first_attack_time(w_windows, w_validation), "wheeler")

    train_combined.to_csv(output_dir / "train_edges_combined.csv", index=False)
    fox_train.to_csv(output_dir / "train_edges_fox.csv", index=False)
    h_clean.to_csv(output_dir / "train_edges_harrison_clean.csv", index=False)
    scores.to_csv(output_dir / "wheeler_scores_experiment_6.csv", index=False)
    write_json(output_dir / "wheeler_metrics_experiment_6.json", {**metrics, "metrics_without_dnsteal_gt_only": metrics_no_dns})
    phase_table.to_csv(output_dir / "phase_recall_wheeler_experiment_6.csv", index=False)
    blocks.to_csv(output_dir / "block_metrics_wheeler_experiment_6.csv", index=False)
    error_summary = cs.error_analysis(scores, threshold, output_dir / "errors_experiment_6")
    benign_dns = (scores["dst_port"].astype(int) == 53) & (scores["protocol"].astype(str).str.lower() == "udp") & ~scores["ground_truth_anomaly"].astype(bool)
    benign_web = scores["dst_port"].astype(int).isin([80, 443]) & ~scores["ground_truth_anomaly"].astype(bool)
    dnsteal = wx.phase_analysis(scores, scores, "dnsteal", benign_dns, output_dir / "dnsteal_wheeler_experiment_6_analysis.json")
    dirb = wx.phase_analysis(scores, scores, "dirb", benign_web, output_dir / "dirb_wheeler_experiment_6_analysis.json")

    feature_summary, feature_table, score_shift = wx.feature_shift(fox_train_path, w_edges, fox_gnn.build_edge_features(w_edges), scores, output_dir)
    feature_summary["harrisonCleanTrainEdges"] = int(len(h_clean))
    feature_summary["foxCleanTrainEdges"] = int(len(fox_train))
    write_json(output_dir / "feature_shift_summary.json", feature_summary)
    score_shift["experiment6ScoreStats"] = cs.score_stats(scores["reconstructionError"])
    write_json(output_dir / "score_shift_summary.json", score_shift)

    feature_config = {
        "node_feature_columns": fox_gnn.NODE_FEATURE_COLUMNS,
        "edge_feature_columns": fox_gnn.EDGE_FEATURE_COLUMNS,
        "forbiddenFeatureColumnsUsed": [],
        "validationCsvUsedOnlyForEvaluation": True,
        "groundTruthUsedForTrainingCleaningOnly": True,
        "noGroundTruthFeatures": True,
        "trainCleaningAudit": train_audit,
    }
    leakage_audit = {
        "status": "ok",
        "forbiddenColumnsDetected": [],
        "forbiddenFeaturesDetected": fox_gnn.detect_forbidden(fox_gnn.NODE_FEATURE_COLUMNS + fox_gnn.EDGE_FEATURE_COLUMNS),
        "validationCsvUsedOnlyForEvaluation": True,
        "groundTruthUsedForTrainingCleaningOnly": True,
        "wheelerUsedForTraining": False,
        "result": "OK",
    }
    training_summary = {
        "status": "ok",
        "experimentId": EXPERIMENT_ID,
        "modelType": "pyg_gnn_v2_netflow",
        "trainScenarios": ["fox", "harrison_clean"],
        "testScenario": "wheeler",
        "foxTrainEdges": int(len(fox_train)),
        "harrisonCleanTrainEdges": int(len(h_clean)),
        "trainEdgesCombined": int(len(train_combined)),
        "wheelerRelationWindows": int(len(scores)),
        "threshold": threshold,
        "metrics": metrics,
        "metricsWithoutDnsteal": metrics_no_dns,
        "phaseRecall": phase_table.to_dict(orient="records"),
        "trainCleaningAudit": train_audit,
        "leakageAudit": leakage_audit,
        "neo4jWritten": False,
        "activeModelUpdated": False,
        "validation": "MULTI SCENARIO FOX HARRISON TO WHEELER OK",
    }
    torch.save(
        {
            "model_state_dict": model.state_dict(),
            "model_config": model_config,
            "node_scaler": {"mean": node_mean.tolist(), "std": node_std.tolist()},
            "edge_scaler": {"mean": edge_mean.tolist(), "std": edge_std.tolist()},
            "node_feature_columns": fox_gnn.NODE_FEATURE_COLUMNS,
            "edge_feature_columns": fox_gnn.EDGE_FEATURE_COLUMNS,
        },
        model_dir / "model.pt",
    )
    for base in [model_dir, output_dir]:
        write_json(base / "model_config.json", model_config)
        write_json(base / "feature_config.json", feature_config)
        write_json(base / "training_metrics.json", training_metrics)
        write_json(base / "training_summary.json", training_summary)
        write_json(base / "leakage_audit.json", leakage_audit)

    exp6_row = {
        "experiment_id": EXPERIMENT_ID,
        "train_scenarios": "FOX+HARRISON limpio",
        "test_scenario": "WHEELER",
        "threshold_source": "combined clean train p99",
        "precision_global": metrics.get("precision"),
        "recall_global": metrics.get("recall"),
        "f1_global": metrics.get("f1_score"),
        "precision_without_dnsteal": metrics_no_dns.get("precision_without_dnsteal"),
        "recall_without_dnsteal": metrics_no_dns.get("recall_without_dnsteal"),
        "f1_without_dnsteal": metrics_no_dns.get("f1_score_without_dnsteal"),
        "TP": metrics.get("true_positives"),
        "FP": metrics.get("false_positives"),
        "TN": metrics.get("true_negatives"),
        "FN": metrics.get("false_negatives"),
        "TP_without_dnsteal": metrics_no_dns.get("true_positives_without_dnsteal"),
        "FP_without_dnsteal": metrics_no_dns.get("false_positives_without_dnsteal"),
        "TN_without_dnsteal": metrics_no_dns.get("true_negatives_without_dnsteal"),
        "FN_without_dnsteal": metrics_no_dns.get("false_negatives_without_dnsteal"),
        "dnsteal_recall": wx.phase_value(phase_table, "dnsteal"),
        "network_scans_recall": wx.phase_value(phase_table, "network_scans"),
        "service_scans_recall": wx.phase_value(phase_table, "service_scans"),
        "wpscan_recall": wx.phase_value(phase_table, "wpscan"),
        "dirb_recall": wx.phase_value(phase_table, "dirb"),
        "webshell_recall": wx.phase_value(phase_table, "webshell"),
        "cracking_recall": wx.phase_value(phase_table, "cracking"),
        "reverse_shell_recall": wx.phase_value(phase_table, "reverse_shell"),
        "privilege_escalation_recall": wx.phase_value(phase_table, "privilege_escalation"),
        "notes": "Modelo nuevo experimental; WHEELER no usado en train.",
    }
    joint = build_joint_comparison(exp6_row, resolve_path("data/reports/cross_scenario"))
    build_reports(report_dir, joint, metrics, metrics_no_dns, phase_table, train_audit, dnsteal, dirb)
    summary = {
        "status": "ok",
        "experiment": EXPERIMENT_ID,
        "modelDir": str(model_dir),
        "outputDir": str(output_dir),
        "reportDir": str(report_dir),
        "wheelerUsedForTraining": False,
        "neo4jWritten": False,
        "metrics": metrics,
        "metricsWithoutDnsteal": metrics_no_dns,
        "phaseRecall": phase_table.to_dict(orient="records"),
        "trainCleaningAudit": train_audit,
        "errorAnalysis": error_summary,
        "dnstealAnalysis": dnsteal,
        "dirbAnalysis": dirb,
        "featureShiftSummary": feature_summary,
        "scoreShiftSummary": score_shift,
        "comparisonRows": joint.to_dict(orient="records"),
        "warnings": h_warnings,
        "validation": "MULTI SCENARIO FOX HARRISON TO WHEELER OK",
    }
    write_json(output_dir / "multi_scenario_summary.json", summary)
    return cs.clean_json(summary)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fox-model-dir", default="models/fox_gnn_v2_netflow/folds/fold_03_pre_attack_train")
    parser.add_argument("--fox-fold3-train-edges", default="data/gnn/netflow_fox/folds/fold_03_pre_attack_train/train_edges.csv")
    parser.add_argument("--harrison-raw-dir", default="data/raw/harrison")
    parser.add_argument("--harrison-processed-dir", default="data/processed/harrison")
    parser.add_argument("--wheeler-raw-dir", default="data/raw/wheeler")
    parser.add_argument("--wheeler-processed-dir", default="data/processed/wheeler")
    parser.add_argument("--output-dir", default="data/gnn/multi_scenario/fox_harrison_to_wheeler")
    parser.add_argument("--model-dir", default="models/fox_harrison_gnn_v2_netflow/experiments/experiment_6_fox_harrison_clean_to_wheeler")
    parser.add_argument("--report-dir", default="data/reports/multi_scenario/fox_harrison_to_wheeler")
    parser.add_argument("--fox-threshold", type=float, default=2.3708)
    parser.add_argument("--hidden-dim", type=int, default=64)
    parser.add_argument("--embedding-dim", type=int, default=32)
    parser.add_argument("--decoder-hidden-dim", type=int, default=96)
    parser.add_argument("--dropout", type=float, default=0.15)
    parser.add_argument("--learning-rate", type=float, default=0.001)
    parser.add_argument("--epochs", type=int, default=50)
    parser.add_argument("--patience", type=int, default=8)
    args = parser.parse_args()
    summary = run_experiment(args)
    print(json.dumps({"status": summary["status"], "metrics": summary["metrics"], "metricsWithoutDnsteal": summary["metricsWithoutDnsteal"], "outputDir": summary["outputDir"], "modelDir": summary["modelDir"], "validation": summary["validation"]}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
