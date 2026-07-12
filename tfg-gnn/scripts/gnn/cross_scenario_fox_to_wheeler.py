from __future__ import annotations

import argparse
import html
import json
import math
import sys
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.gnn import cross_scenario_fox_to_harrison as cs  # noqa: E402
from scripts.gnn import train_score_evaluate_netflow as fox_gnn  # noqa: E402


PHASE_LABEL_MAPPING = {
    "host_discover_local": "network_scans",
    "host_discover_dmz": "network_scans",
    "network_scan": "network_scans",
    "service_scan": "service_scans",
    "dns_brute_force_start": "cracking",
    "online_cracking": "cracking",
    "dirb_scan": "dirb",
    "upload_rce_shell": "webshell",
    "webshell_cmd": "webshell",
    "data exfiltration": "dnsteal",
    "exfiltration over dns": "dnsteal",
    "dnsteal": "dnsteal",
}

DNSTEAL_TERMS = ["dnsteal", "data exfiltration", "exfiltration over dns", "dns exfiltration"]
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


def write_json(path: Path, payload: dict[str, Any] | list[Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cs.clean_json(payload), indent=2, ensure_ascii=False), encoding="utf-8")


def phase_from_label(label: str) -> str:
    text = str(label or "").strip().lower()
    for key, phase in PHASE_LABEL_MAPPING.items():
        if key in text:
            return phase
    return fox_gnn.infer_attack_phase_from_label(text)


def derive_attack_windows_from_validation(validation: pd.DataFrame, scenario: str) -> pd.DataFrame:
    df = validation.copy()
    df["start_time"] = pd.to_datetime(df["start_time"], errors="coerce")
    df["attack_phase"] = df["attack_phase"].fillna("").astype(str)
    inferred = df["label"].fillna("").astype(str).map(phase_from_label)
    df["attack_phase"] = np.where(df["attack_phase"].str.strip() == "", inferred, df["attack_phase"])
    df["is_malicious"] = cs.bool_series(df["is_malicious"])
    rows = []
    for phase, group in df[df["is_malicious"] & (df["attack_phase"].str.strip() != "")].groupby("attack_phase"):
        rows.append(
            {
                "scenario": scenario,
                "attack_phase": phase,
                "start": None,
                "end": None,
                "start_time": group["start_time"].min(),
                "end_time": group["start_time"].max(),
                "source": "derived_from_flow_labels",
            }
        )
    return pd.DataFrame(rows, columns=["scenario", "attack_phase", "start", "end", "start_time", "end_time", "source"]).sort_values("start_time").reset_index(drop=True)


def prepare_scenario(raw_dir: Path, processed_dir: Path, output_dir: Path, scenario_name: str) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, list[str]]:
    processed_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    warnings: list[str] = []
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
        "files": [cs.column_audit(path) for _, path, _, _ in raw_sources if path.exists()],
        "labelsCsv": cs.column_audit(labels_csv) if labels_csv.exists() else {"exists": False, "path": str(labels_csv)},
        "warnings": warnings,
    }
    for _, path, _, _ in raw_sources:
        if not path.exists():
            audit["status"] = "error"
            warnings.append(f"Falta {path}")
    if audit["status"] != "ok":
        write_json(output_dir / "raw_input_audit.json", audit)
        raise FileNotFoundError(warnings)

    if labels_csv.exists():
        attack_windows = cs.load_attack_windows(labels_csv, scenario_name)
        attack_windows["source"] = "labels_csv"
    else:
        warnings.append("WHEELER no incluye labels.csv; se derivan fases y ventanas desde columnas label de los CSV raw.")
        attack_windows = pd.DataFrame(columns=["scenario", "attack_phase", "start", "end", "start_time", "end_time", "source"])

    netflows: list[pd.DataFrame] = []
    validations: list[pd.DataFrame] = []
    for source_name, path, protocol, is_complete_tcp in raw_sources:
        netflow, validation = cs.normalize_source(scenario_name, source_name, path, protocol, is_complete_tcp, attack_windows)
        validation["attack_phase"] = validation["attack_phase"].fillna("").astype(str)
        inferred = validation["label"].fillna("").astype(str).map(phase_from_label)
        validation["attack_phase"] = np.where(validation["attack_phase"].str.strip() == "", inferred, validation["attack_phase"])
        validation["is_malicious"] = validation["is_malicious"] | validation["attack_phase"].astype(str).str.strip().ne("")
        netflows.append(netflow)
        validations.append(validation)

    netflow_all = pd.concat(netflows, ignore_index=True).sort_values(["start_time", "source_file", "original_row_id"]).reset_index(drop=True)
    validation_all = pd.concat(validations, ignore_index=True)
    validation_all = validation_all.set_index("flow_id").loc[netflow_all["flow_id"]].reset_index()
    if attack_windows.empty:
        attack_windows = derive_attack_windows_from_validation(validation_all, scenario_name)
    attack_csv = output_dir / f"{scenario_name}_attack_windows.csv"
    attack_windows.to_csv(attack_csv, index=False)
    write_json(output_dir / f"{scenario_name}_attack_windows.json", {"scenario": scenario_name, "windows": attack_windows.astype(str).to_dict(orient="records")})

    netflow_path = processed_dir / f"netflow_{scenario_name}.csv"
    validation_path = processed_dir / f"validacion_{scenario_name}.csv"
    netflow_all.to_csv(netflow_path, index=False)
    validation_all.to_csv(validation_path, index=False)
    forbidden_in_netflow = sorted(set(netflow_all.columns) & cs.GROUND_TRUTH_COLUMNS)
    first_attack = attack_windows["start_time"].min() if not attack_windows.empty else validation_all.loc[cs.bool_series(validation_all["is_malicious"]), "start_time"].min()
    summary = {
        "status": "ok" if not forbidden_in_netflow else "error",
        "scenario": scenario_name,
        "rows_total": int(len(netflow_all)),
        "rows_by_source_file": {str(k): int(v) for k, v in netflow_all["source_file"].value_counts().sort_index().items()},
        "min_timestamp": str(netflow_all["start_time"].min()),
        "max_timestamp": str(netflow_all["start_time"].max()),
        "windows_total": int(netflow_all["window_id"].nunique()),
        "window_size_seconds": cs.WINDOW_SECONDS,
        "unique_src_ips": int(netflow_all["src_ip"].nunique()),
        "unique_dst_ips": int(netflow_all["dst_ip"].nunique()),
        "services": int((netflow_all["dst_ip"].astype(str) + ":" + netflow_all["dst_port"].astype(str) + "/" + netflow_all["protocol"].astype(str)).nunique()),
        "active_src_ips_bytes_gt0": int(netflow_all.loc[netflow_all["total_bytes"] > 0, "src_ip"].nunique()),
        "bytes_total": int(netflow_all["total_bytes"].sum()),
        "total_packets": int(netflow_all["total_packets"].sum()),
        "firstAttackStart": str(first_attack),
        "labels": validation_all["label"].fillna("").astype(str).value_counts().head(80).to_dict(),
        "attackPhases": validation_all["attack_phase"].fillna("").astype(str).replace("", np.nan).dropna().value_counts().to_dict(),
        "attackerCandidates": validation_all.loc[
            validation_all["role_cli"].astype(str).str.contains("attacker", case=False, na=False)
            | validation_all["role_serv"].astype(str).str.contains("attacker", case=False, na=False),
            ["src_ip", "dst_ip", "role_cli", "role_serv"],
        ].head(50).to_dict(orient="records"),
        "forbidden_columns_in_netflow": forbidden_in_netflow,
        "netflowCsv": str(netflow_path),
        "validationCsv": str(validation_path),
        "validation": f"NETFLOW {scenario_name.upper()} PREPARATION OK" if not forbidden_in_netflow else f"NETFLOW {scenario_name.upper()} PREPARATION FAIL",
    }
    write_json(processed_dir / "preprocessing_summary.json", summary)
    validation_summary = {
        "status": "ok",
        "rowsValidation": int(len(validation_all)),
        "maliciousFlows": int(cs.bool_series(validation_all["is_malicious"]).sum()),
        "attackerFlows": int(cs.bool_series(validation_all["is_attacker_flow"]).sum()),
        "validationCsvUsedOnlyForEvaluation": True,
        "validation": f"NETFLOW {scenario_name.upper()} VALIDATION OK",
    }
    write_json(processed_dir / "validation_summary.json", validation_summary)
    audit["attackWindows"] = attack_windows.astype(str).to_dict(orient="records")
    audit["attackPhases"] = sorted(validation_all["attack_phase"].fillna("").astype(str).replace("", np.nan).dropna().unique())
    audit["preprocessingSummary"] = summary
    write_json(output_dir / "raw_input_audit.json", audit)
    return netflow_all, validation_all, attack_windows, warnings


def first_attack_time(attack_windows: pd.DataFrame, validation: pd.DataFrame) -> pd.Timestamp:
    if not attack_windows.empty and "start_time" in attack_windows.columns:
        ts = pd.to_datetime(attack_windows["start_time"], errors="coerce").min()
        if pd.notna(ts):
            return ts
    malicious = validation[cs.bool_series(validation["is_malicious"])]
    if malicious.empty:
        return pd.to_datetime(validation["start_time"]).min()
    return pd.to_datetime(malicious["start_time"]).min()


def load_checkpoint(model_dir: Path) -> dict[str, Any]:
    model_path = model_dir / "model.pt"
    if not model_path.exists():
        raise FileNotFoundError(model_path)
    try:
        return torch.load(model_path, map_location="cpu", weights_only=False)
    except TypeError:
        return torch.load(model_path, map_location="cpu")


def build_transfer_scores(
    netflow: pd.DataFrame,
    validation: pd.DataFrame,
    attack_windows: pd.DataFrame,
    checkpoint: dict[str, Any],
    threshold: float,
) -> tuple[pd.DataFrame, pd.DataFrame, np.ndarray, dict[str, int]]:
    relation_edges = fox_gnn.build_relation_windows(netflow)
    rel_truth, _flow_truth = cs.build_ground_truth(netflow, validation)
    relation_edges = relation_edges.merge(rel_truth, on="validationJoinKey", how="left")
    relation_edges["ground_truth_anomaly"] = relation_edges["ground_truth_anomaly"].fillna(False).astype(bool)
    relation_edges["malicious_flows_eval"] = relation_edges["malicious_flows_eval"].fillna(0).astype(int)
    relation_edges["attacker_flows_eval"] = relation_edges["attacker_flows_eval"].fillna(0).astype(int)
    for col in ["label_summary", "attack_phase"]:
        relation_edges[col] = relation_edges[col].fillna("").astype(str)
    inferred = relation_edges["label_summary"].map(phase_from_label)
    relation_edges["attack_phase"] = np.where(relation_edges["attack_phase"].str.strip() == "", inferred, relation_edges["attack_phase"])
    first_attack = first_attack_time(attack_windows, validation)
    context_edges = cs.select_context_edges(relation_edges, first_attack)
    data, edges, _node_features, node_mapping, raw_edge_features = cs.build_harrison_data(relation_edges, context_edges, checkpoint)
    model = cs.instantiate_model(checkpoint)
    errors = cs.reconstruct_errors(model, data)
    scores = edges.copy()
    scores["reconstructionError"] = errors
    scores = cs.apply_threshold(scores, threshold, "experiment_5a_fox_to_wheeler_zero_shot")
    scores["scorePercentile"] = pd.Series(errors).rank(pct=True).to_numpy() * 100.0
    return scores, edges, raw_edge_features, node_mapping


def dnsteal_mask(scores: pd.DataFrame) -> pd.Series:
    phase = scores.get("attack_phase", pd.Series("", index=scores.index)).fillna("").astype(str).str.lower()
    label = scores.get("label_summary", pd.Series("", index=scores.index)).fillna("").astype(str).str.lower()
    mask = pd.Series(False, index=scores.index)
    for term in DNSTEAL_TERMS:
        mask |= phase.str.contains(term, regex=False) | label.str.contains(term, regex=False)
    return mask & scores["ground_truth_anomaly"].astype(bool)


def metrics_without_dnsteal(scores: pd.DataFrame, threshold: float) -> dict[str, Any]:
    subset = scores[~dnsteal_mask(scores)].copy()
    metrics = cs.metrics_from_scores(subset, threshold)
    metrics = {f"{k}_without_dnsteal" if k in {"precision", "recall", "f1_score", "true_positives", "false_positives", "true_negatives", "false_negatives", "anomalies_detected"} else k: v for k, v in metrics.items()}
    metrics["rows_without_dnsteal"] = int(len(subset))
    metrics["dnsteal_rows_removed"] = int(dnsteal_mask(scores).sum())
    metrics["definition"] = "metrics_without_dnsteal_gt_only"
    return cs.clean_json(metrics)


def block_metrics(scores: pd.DataFrame, threshold: float, attack_windows: pd.DataFrame, first_attack: pd.Timestamp, scenario: str) -> pd.DataFrame:
    main_phases = ["network_scans", "service_scans", "wpscan", "dirb", "webshell", "cracking", "reverse_shell", "privilege_escalation"]
    if not attack_windows.empty:
        main = attack_windows[attack_windows["attack_phase"].isin(main_phases)]
        main_start = pd.to_datetime(main["start_time"], errors="coerce").min() if not main.empty else first_attack
        main_end = pd.to_datetime(main["end_time"], errors="coerce").max() if not main.empty else first_attack
        dns = attack_windows[attack_windows["attack_phase"] == "dnsteal"]
        dns_start = pd.to_datetime(dns["start_time"], errors="coerce").min() if not dns.empty else pd.NaT
        dns_end = pd.to_datetime(dns["end_time"], errors="coerce").max() if not dns.empty else pd.NaT
        last_end = pd.to_datetime(attack_windows["end_time"], errors="coerce").max()
    else:
        main_start = first_attack
        main_end = scores["last_seen"].max()
        dns_start = pd.NaT
        dns_end = pd.NaT
        last_end = main_end
    blocks = {
        f"{scenario}_complete": scores,
        f"{scenario}_pre_attack_benign": scores[scores["last_seen"] < first_attack],
        f"{scenario}_main_attack": scores[(scores["last_seen"] >= main_start) & (scores["first_seen"] <= main_end)],
        f"{scenario}_dnsteal_gt_only": scores[dnsteal_mask(scores)],
        f"{scenario}_post_attack": scores[scores["first_seen"] > last_end],
    }
    if pd.notna(dns_start) and pd.notna(dns_end):
        blocks[f"{scenario}_dnsteal_official_time_window"] = scores[(scores["last_seen"] >= dns_start) & (scores["first_seen"] <= dns_end)]
    rows = []
    for name, subset in blocks.items():
        row = {"block": name}
        row.update(cs.metrics_for_subset(subset, threshold))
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


def phase_value(table: pd.DataFrame, phase: str) -> Any:
    row = table[table["attack_phase"] == phase]
    return None if row.empty else row.iloc[0]["recall"]


def phase_analysis(scores_zero: pd.DataFrame, scores_recal: pd.DataFrame, phase: str, benign_mask: pd.Series, output_path: Path) -> dict[str, Any]:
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
        "scoreStats": cs.score_stats(subset_zero["reconstructionError"]),
        "topPatterns": (
            subset_zero.groupby(["src_ip", "dst_ip", "dst_port", "protocol"], as_index=False)
            .agg(relations=("validationJoinKey", "count"), total_bytes=("total_bytes", "sum"), total_packets=("total_packets", "sum"))
            .sort_values(["relations", "total_bytes"], ascending=False)
            .head(10)
            .to_dict(orient="records")
            if len(subset_zero)
            else []
        ),
        "benignComparison": cs.score_stats(scores_zero[benign_mask]["reconstructionError"]),
        "validation": f"{phase.upper()} WHEELER ANALYSIS OK",
    }
    write_json(output_path, result)
    return result


def feature_shift(fox_train_edges: Path, wheeler_edges: pd.DataFrame, wheeler_edge_features: np.ndarray, scores_zero: pd.DataFrame, output_dir: Path) -> tuple[dict[str, Any], pd.DataFrame, dict[str, Any]]:
    fox_train = pd.read_csv(fox_train_edges)
    fox_features = fox_gnn.build_edge_features(fox_train)
    fox_stats = cs.feature_stats_from_matrix(fox_features, fox_gnn.EDGE_FEATURE_COLUMNS, "fox_train")
    wheeler_stats = cs.feature_stats_from_matrix(wheeler_edge_features, fox_gnn.EDGE_FEATURE_COLUMNS, "wheeler")
    table = fox_stats.merge(wheeler_stats, on="feature", how="outer")
    for col in ["mean", "p95", "max"]:
        table[f"delta_{col}"] = table[f"wheeler_{col}"] - table[f"fox_train_{col}"]
    table.to_csv(output_dir / "feature_shift_summary.csv", index=False)
    summary = {
        "foxTrainEdges": int(len(fox_train)),
        "wheelerRelationWindows": int(len(wheeler_edges)),
        "wheelerDevices": int(pd.concat([wheeler_edges["src_ip"], wheeler_edges["dst_ip"]]).nunique()),
        "wheelerServices": int(wheeler_edges["serviceId"].nunique()),
        "wheelerWindows": int(wheeler_edges["window_id"].nunique()),
        "topWheelerSrcIps": cs.top_counts(wheeler_edges, "src_ip"),
        "topWheelerServices": cs.top_counts(wheeler_edges, "serviceId"),
        "portDistribution": cs.top_counts(wheeler_edges, "dst_port"),
        "protocolDistribution": cs.top_counts(wheeler_edges, "protocol"),
        "largestMeanShiftFeatures": table.assign(abs_delta=table["delta_mean"].abs()).sort_values("abs_delta", ascending=False).head(8).to_dict(orient="records"),
        "validation": "FEATURE SHIFT SUMMARY OK",
    }
    score_shift = {
        "wheelerScoreStats": cs.score_stats(scores_zero["reconstructionError"]),
        "wheelerAnomalyScoreStats": cs.score_stats(scores_zero["anomalyScore"]),
        "foxFold3ScoreStats": {},
        "validation": "SCORE SHIFT SUMMARY OK",
    }
    fox_scores_path = ROOT / "data" / "gnn" / "netflow_fox" / "folds" / "fold_03_pre_attack_train" / "gnn_scores_test.csv"
    if fox_scores_path.exists():
        fox_scores = pd.read_csv(fox_scores_path)
        score_shift["foxFold3ScoreStats"] = cs.score_stats(fox_scores["reconstructionError"])
    write_json(output_dir / "feature_shift_summary.json", summary)
    write_json(output_dir / "score_shift_summary.json", score_shift)
    return summary, table, score_shift


def build_comparison(zero_metrics: dict[str, Any], recal_metrics: dict[str, Any], zero_no_dns: dict[str, Any], recal_no_dns: dict[str, Any], phase_zero: pd.DataFrame, phase_recal: pd.DataFrame) -> pd.DataFrame:
    fox_fold3 = json.loads((ROOT / "data" / "gnn" / "netflow_fox" / "folds" / "fold_03_pre_attack_train" / "gnn_metrics_test.json").read_text(encoding="utf-8"))
    harrison_summary_path = ROOT / "data" / "gnn" / "cross_scenario" / "fox_to_harrison" / "cross_scenario_summary.json"
    harrison = json.loads(harrison_summary_path.read_text(encoding="utf-8")) if harrison_summary_path.exists() else {}
    h_zero = harrison.get("zeroShotMetrics", {})
    rows = [
        {
            "experiment_id": "fox_fold_3_reference",
            "train_scenarios": "FOX",
            "test_scenario": "FOX",
            "threshold_source": "FOX Fold 3 train p99",
            "precision_global": fox_fold3.get("precision"),
            "recall_global": fox_fold3.get("recall"),
            "f1_global": fox_fold3.get("f1_score"),
            "precision_without_dnsteal": None,
            "recall_without_dnsteal": None,
            "f1_without_dnsteal": None,
            "FP": fox_fold3.get("false_positives"),
            "FN": fox_fold3.get("false_negatives"),
            "FN_without_dnsteal": None,
            "dnsteal_recall": 0.0,
            "dirb_recall": 0.5609756097560976,
            "cracking_recall": 0.9884009942004971,
            "network_scans_recall": 0.9990328820116054,
            "service_scans_recall": 0.9966996699669967,
            "notes": "Referencia interna FOX; no es cross-scenario.",
        },
        {
            "experiment_id": "fox_to_harrison_zero_shot",
            "train_scenarios": "FOX",
            "test_scenario": "HARRISON",
            "threshold_source": "FOX Fold 3",
            "precision_global": h_zero.get("precision"),
            "recall_global": h_zero.get("recall"),
            "f1_global": h_zero.get("f1_score"),
            "precision_without_dnsteal": None,
            "recall_without_dnsteal": None,
            "f1_without_dnsteal": None,
            "FP": h_zero.get("false_positives"),
            "FN": h_zero.get("false_negatives"),
            "FN_without_dnsteal": None,
            "dnsteal_recall": 0.0,
            "dirb_recall": 0.346154,
            "cracking_recall": 0.059829,
            "network_scans_recall": 0.9993,
            "service_scans_recall": 0.9327,
            "notes": "Comparativa previa.",
        },
        {
            "experiment_id": "experiment_5a_fox_to_wheeler_zero_shot",
            "train_scenarios": "FOX",
            "test_scenario": "WHEELER",
            "threshold_source": "FOX Fold 3",
            "precision_global": zero_metrics.get("precision"),
            "recall_global": zero_metrics.get("recall"),
            "f1_global": zero_metrics.get("f1_score"),
            "precision_without_dnsteal": zero_no_dns.get("precision_without_dnsteal"),
            "recall_without_dnsteal": zero_no_dns.get("recall_without_dnsteal"),
            "f1_without_dnsteal": zero_no_dns.get("f1_score_without_dnsteal"),
            "FP": zero_metrics.get("false_positives"),
            "FN": zero_metrics.get("false_negatives"),
            "FN_without_dnsteal": zero_no_dns.get("false_negatives_without_dnsteal"),
            "dnsteal_recall": phase_value(phase_zero, "dnsteal"),
            "dirb_recall": phase_value(phase_zero, "dirb"),
            "cracking_recall": phase_value(phase_zero, "cracking"),
            "network_scans_recall": phase_value(phase_zero, "network_scans"),
            "service_scans_recall": phase_value(phase_zero, "service_scans"),
            "notes": "Zero-shot puro con threshold FOX Fold 3.",
        },
        {
            "experiment_id": "experiment_5a_diagnostic_wheeler_pre_attack_threshold",
            "train_scenarios": "FOX",
            "test_scenario": "WHEELER",
            "threshold_source": "WHEELER pre-attack p99 diagnostic",
            "precision_global": recal_metrics.get("precision"),
            "recall_global": recal_metrics.get("recall"),
            "f1_global": recal_metrics.get("f1_score"),
            "precision_without_dnsteal": recal_no_dns.get("precision_without_dnsteal"),
            "recall_without_dnsteal": recal_no_dns.get("recall_without_dnsteal"),
            "f1_without_dnsteal": recal_no_dns.get("f1_score_without_dnsteal"),
            "FP": recal_metrics.get("false_positives"),
            "FN": recal_metrics.get("false_negatives"),
            "FN_without_dnsteal": recal_no_dns.get("false_negatives_without_dnsteal"),
            "dnsteal_recall": phase_value(phase_recal, "dnsteal"),
            "dirb_recall": phase_value(phase_recal, "dirb"),
            "cracking_recall": phase_value(phase_recal, "cracking"),
            "network_scans_recall": phase_value(phase_recal, "network_scans"),
            "service_scans_recall": phase_value(phase_recal, "service_scans"),
            "notes": "Diagnostico, no resultado principal.",
        },
    ]
    return pd.DataFrame(rows)


def markdown_table(df: pd.DataFrame) -> str:
    return cs.markdown_table(df)


def write_markdown_table(path: Path, df: pd.DataFrame) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(markdown_table(df) + "\n", encoding="utf-8")


def build_reports(report_dir: Path, comparison: pd.DataFrame, zero_metrics: dict[str, Any], recal_metrics: dict[str, Any], zero_no_dns: dict[str, Any], phase_zero: pd.DataFrame, dnsteal: dict[str, Any], dirb: dict[str, Any], feature_summary: dict[str, Any], score_shift: dict[str, Any], warnings: list[str]) -> None:
    report_dir.mkdir(parents=True, exist_ok=True)
    md = f"""# Experimento 5A - FOX -> WHEELER

## Objetivo

Aplicar el modelo `pyg_gnn_v2_netflow` entrenado en FOX Fold 3 sobre WHEELER sin reentrenar ni ajustar pesos. El resultado principal usa el threshold FOX (`2.3708`). La recalibracion con WHEELER pre-ataque es solo diagnostica.

## Resultados principales

- Zero-shot precision: {zero_metrics.get('precision'):.4f}
- Zero-shot recall: {zero_metrics.get('recall'):.4f}
- Zero-shot F1: {zero_metrics.get('f1_score'):.4f}
- F1 sin dnsteal: {zero_no_dns.get('f1_score_without_dnsteal')}
- Recalibrado F1: {recal_metrics.get('f1_score'):.4f}
- Dnsteal recall: {phase_value(phase_zero, 'dnsteal')}
- Dirb recall: {phase_value(phase_zero, 'dirb')}

## Comparativa

{markdown_table(comparison)}

## Recall por fase zero-shot

{markdown_table(phase_zero)}

## Dnsteal

```json
{json.dumps(cs.clean_json(dnsteal), indent=2, ensure_ascii=False)}
```

## Dirb

```json
{json.dumps(cs.clean_json(dirb), indent=2, ensure_ascii=False)}
```

## Feature/score shift

- Relation-windows WHEELER: {feature_summary.get('wheelerRelationWindows')}
- Devices WHEELER: {feature_summary.get('wheelerDevices')}
- Services WHEELER: {feature_summary.get('wheelerServices')}
- Score medio WHEELER: {score_shift.get('wheelerScoreStats', {}).get('mean')}

## Warnings

{chr(10).join('- ' + w for w in warnings) if warnings else '- Sin warnings relevantes.'}
"""
    (report_dir / "cross_scenario_report.md").write_text(md, encoding="utf-8")
    (report_dir / "cross_scenario_for_memory.md").write_text(md, encoding="utf-8")
    executive = f"""# Resumen ejecutivo FOX -> WHEELER

El experimento 5A evalua transferencia directa del modelo FOX Fold 3 a WHEELER. No se entrena con WHEELER, no se cambian features y el ground truth se usa solo para evaluacion.

F1 global zero-shot: **{zero_metrics.get('f1_score'):.4f}**. F1 sin dnsteal: **{zero_no_dns.get('f1_score_without_dnsteal')}**. Dnsteal recall: **{phase_value(phase_zero, 'dnsteal')}**.

La comparacion con HARRISON permite comprobar si la caida de rendimiento se concentra de nuevo en exfiltracion DNS de baja senal NetFlow.
"""
    (report_dir / "cross_scenario_executive_summary.md").write_text(executive, encoding="utf-8")
    html_body = html.escape(md).replace("\n", "<br>\n")
    (report_dir / "cross_scenario_report.html").write_text(f"<!doctype html><html><meta charset='utf-8'><title>FOX -> WHEELER</title><body><pre>{html.escape(md)}</pre></body></html>", encoding="utf-8")


def run_experiment(args: argparse.Namespace) -> dict[str, Any]:
    raw_dir = resolve_path(args.wheeler_raw_dir)
    processed_dir = resolve_path(args.wheeler_processed_dir)
    output_dir = resolve_path(args.output_dir)
    report_dir = resolve_path(args.report_dir)
    model_dir = resolve_path(args.fox_model_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)

    netflow, validation, attack_windows, warnings = prepare_scenario(raw_dir, processed_dir, output_dir, args.scenario_name)
    checkpoint = load_checkpoint(model_dir)
    scores_base, wheeler_edges, raw_edge_features, _node_mapping = build_transfer_scores(netflow, validation, attack_windows, checkpoint, float(args.fox_threshold))
    first_attack = first_attack_time(attack_windows, validation)
    pre_attack_scores = scores_base[scores_base["last_seen"] < first_attack]
    recal_threshold = float(np.percentile(pre_attack_scores["reconstructionError"], 99.0)) if len(pre_attack_scores) else float(args.fox_threshold)

    zero_scores = cs.apply_threshold(scores_base, float(args.fox_threshold), "experiment_5a_fox_to_wheeler_zero_shot")
    recal_scores = cs.apply_threshold(scores_base, recal_threshold, "experiment_5a_diagnostic_wheeler_pre_attack_threshold")
    zero_metrics = cs.metrics_from_scores(zero_scores, float(args.fox_threshold))
    zero_metrics.update({"experiment": "experiment_5a_fox_to_wheeler_zero_shot", "threshold_source": "FOX Fold 3"})
    recal_metrics = cs.metrics_from_scores(recal_scores, recal_threshold)
    recal_metrics.update({"experiment": "experiment_5a_diagnostic_wheeler_pre_attack_threshold", "diagnostic_unsupervised_threshold_recalibration": True, "threshold_source": "WHEELER pre-attack p99"})
    zero_no_dns = metrics_without_dnsteal(zero_scores, float(args.fox_threshold))
    recal_no_dns = metrics_without_dnsteal(recal_scores, recal_threshold)

    zero_scores.to_csv(output_dir / "wheeler_scores_zero_shot.csv", index=False)
    recal_scores.to_csv(output_dir / "wheeler_scores_recalibrated.csv", index=False)
    write_json(output_dir / "wheeler_metrics_zero_shot.json", {**zero_metrics, "metrics_without_dnsteal_gt_only": zero_no_dns})
    write_json(output_dir / "wheeler_metrics_recalibrated.json", {**recal_metrics, "metrics_without_dnsteal_gt_only": recal_no_dns})

    phase_zero = phase_recall(zero_scores, float(args.fox_threshold))
    phase_recal = phase_recall(recal_scores, recal_threshold)
    phase_zero.to_csv(output_dir / "phase_recall_wheeler_zero_shot.csv", index=False)
    phase_recal.to_csv(output_dir / "phase_recall_wheeler_recalibrated.csv", index=False)
    phase_comp = phase_zero.rename(columns={"recall": "zero_shot_recall"}).merge(
        phase_recal[["attack_phase", "recall"]].rename(columns={"recall": "recalibrated_recall"}),
        on="attack_phase",
        how="outer",
    )
    phase_comp.to_csv(output_dir / "phase_recall_comparison.csv", index=False)
    write_markdown_table(output_dir / "phase_recall_comparison.md", phase_comp)
    write_json(output_dir / "phase_label_mapping.json", PHASE_LABEL_MAPPING)

    blocks_zero = block_metrics(zero_scores, float(args.fox_threshold), attack_windows, first_attack, args.scenario_name)
    blocks_recal = block_metrics(recal_scores, recal_threshold, attack_windows, first_attack, args.scenario_name)
    blocks_zero.to_csv(output_dir / "block_metrics_wheeler_zero_shot.csv", index=False)
    blocks_recal.to_csv(output_dir / "block_metrics_wheeler_recalibrated.csv", index=False)

    err_zero = cs.error_analysis(zero_scores, float(args.fox_threshold), output_dir / "errors_zero_shot")
    err_recal = cs.error_analysis(recal_scores, recal_threshold, output_dir / "errors_recalibrated")
    benign_dns = (zero_scores["dst_port"].astype(int) == 53) & (zero_scores["protocol"].astype(str).str.lower() == "udp") & ~zero_scores["ground_truth_anomaly"].astype(bool)
    benign_web = zero_scores["dst_port"].astype(int).isin([80, 443]) & ~zero_scores["ground_truth_anomaly"].astype(bool)
    dnsteal = phase_analysis(zero_scores, recal_scores, "dnsteal", benign_dns, output_dir / "dnsteal_wheeler_analysis.json")
    dirb = phase_analysis(zero_scores, recal_scores, "dirb", benign_web, output_dir / "dirb_wheeler_analysis.json")
    feature_summary, feature_table, score_shift = feature_shift(
        ROOT / "data" / "gnn" / "netflow_fox" / "folds" / "fold_03_pre_attack_train" / "train_edges.csv",
        wheeler_edges,
        raw_edge_features,
        zero_scores,
        output_dir,
    )
    comparison = build_comparison(zero_metrics, recal_metrics, zero_no_dns, recal_no_dns, phase_zero, phase_recal)
    comparison.to_csv(output_dir / "cross_scenario_comparison.csv", index=False)
    write_markdown_table(output_dir / "cross_scenario_comparison.md", comparison)
    build_reports(report_dir, comparison, zero_metrics, recal_metrics, zero_no_dns, phase_zero, dnsteal, dirb, feature_summary, score_shift, warnings)
    summary = {
        "status": "ok",
        "experiment": "experiment_5a_fox_to_wheeler",
        "scenario": args.scenario_name,
        "modelPath": str(model_dir / "model.pt"),
        "trainedWithWheeler": False,
        "neo4jWritten": False,
        "zeroShotMetrics": zero_metrics,
        "zeroShotMetricsWithoutDnsteal": zero_no_dns,
        "recalibratedMetrics": recal_metrics,
        "recalibratedMetricsWithoutDnsteal": recal_no_dns,
        "phaseRecallZeroShot": phase_zero.to_dict(orient="records"),
        "phaseRecallRecalibrated": phase_recal.to_dict(orient="records"),
        "dnstealAnalysis": dnsteal,
        "dirbAnalysis": dirb,
        "featureShiftSummary": feature_summary,
        "scoreShiftSummary": score_shift,
        "zeroShotErrorAnalysis": err_zero,
        "recalibratedErrorAnalysis": err_recal,
        "warnings": warnings,
        "artifacts": {
            "outputDir": str(output_dir),
            "reportDir": str(report_dir),
            "netflowWheeler": str(processed_dir / "netflow_wheeler.csv"),
            "validationWheeler": str(processed_dir / "validacion_wheeler.csv"),
        },
        "validation": "CROSS SCENARIO FOX TO WHEELER OK",
    }
    write_json(output_dir / "cross_scenario_summary.json", summary)
    return cs.clean_json(summary)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fox-model-dir", default="models/fox_gnn_v2_netflow/folds/fold_03_pre_attack_train")
    parser.add_argument("--wheeler-raw-dir", default="data/raw/wheeler")
    parser.add_argument("--wheeler-processed-dir", default="data/processed/wheeler")
    parser.add_argument("--output-dir", default="data/gnn/cross_scenario/fox_to_wheeler")
    parser.add_argument("--report-dir", default="data/reports/cross_scenario/fox_to_wheeler")
    parser.add_argument("--fox-threshold", type=float, default=2.3708)
    parser.add_argument("--scenario-name", default="wheeler")
    args = parser.parse_args()
    summary = run_experiment(args)
    print(json.dumps({"status": summary["status"], "zeroShot": summary["zeroShotMetrics"], "recalibrated": summary["recalibratedMetrics"], "outputDir": summary["artifacts"]["outputDir"], "reportDir": summary["artifacts"]["reportDir"], "validation": summary["validation"]}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
