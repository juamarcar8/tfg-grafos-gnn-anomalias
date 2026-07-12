from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = ROOT / "data" / "raw" / "fox"
OUT_DIR = ROOT / "data" / "processed" / "fox"

NETFLOW_CSV = OUT_DIR / "netflow_fox.csv"
VALIDATION_CSV = OUT_DIR / "validacion_fox.csv"
SUMMARY_JSON = OUT_DIR / "netflow_fox_summary.json"

WINDOW_SECONDS = 60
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
    "attackerFlows",
    "maliciousFlows",
}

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
}

RAW_SOURCES = [
    ("tcp_complete", RAW_DIR / "tcp_complete.csv", "tcp", True),
    ("tcp_nocomplete", RAW_DIR / "tcp_nocomplete.csv", "tcp", False),
    ("udp_complete", RAW_DIR / "udp_complete.csv", "udp", True),
]


def numeric(series: pd.Series) -> pd.Series:
    return pd.to_numeric(series, errors="coerce").fillna(0)


def clean_ip(series: pd.Series) -> pd.Series:
    return series.fillna("").astype(str).str.strip()


def deterministic_flow_id(source_file: str, original_row_id: pd.Series, src_ip: pd.Series, dst_ip: pd.Series, dst_port: pd.Series, protocol: str) -> pd.Series:
    values = (
        source_file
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


def normalize_source(source_name: str, path: Path, protocol: str, is_complete_tcp: bool) -> tuple[pd.DataFrame, pd.DataFrame]:
    if not path.exists():
        raise FileNotFoundError(path)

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

    required = [src_ip_col, src_port_col, dst_ip_col, dst_port_col, bytes_src_col, bytes_dst_col, packets_src_col, packets_dst_col, "timestamp"]
    missing = [column for column in required if column not in df.columns]
    if missing:
        raise ValueError(f"{path.name} missing required columns: {missing}")

    src_ip = clean_ip(df[src_ip_col])
    dst_ip = clean_ip(df[dst_ip_col])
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
    flows = pd.Series(1, index=df.index, dtype="int64")
    flow_id = deterministic_flow_id(source_name, original_row_id, src_ip, dst_ip, dst_port, protocol)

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
            "window_id": window_start.dt.strftime("fox_%Y%m%d_%H%M00"),
            "window_start": window_start,
            "window_end": window_end,
            "bytes_src_to_dst": bytes_src_to_dst,
            "bytes_dst_to_src": bytes_dst_to_src,
            "total_bytes": total_bytes.astype("int64"),
            "packets_src_to_dst": packets_src_to_dst,
            "packets_dst_to_src": packets_dst_to_src,
            "total_packets": total_packets.astype("int64"),
            "flows": flows,
            "tcp_flags": "",
            "flow_state": "complete" if is_complete_tcp else "incomplete",
            "is_complete_tcp": bool(is_complete_tcp) if protocol == "tcp" else False,
            "avg_bytes_per_flow": total_bytes.astype(float),
            "avg_packets_per_flow": total_packets.astype(float),
            "relation_key": src_ip + "|" + dst_ip + ":" + dst_port.astype(str) + "/" + protocol + "|" + window_start.dt.strftime("fox_%Y%m%d_%H%M00"),
        }
    )

    label = df["label"].fillna("").astype(str) if "label" in df.columns else pd.Series("", index=df.index)
    role_cli = df["role_cli"].fillna("").astype(str) if "role_cli" in df.columns else pd.Series("", index=df.index)
    role_serv = df["role_serv"].fillna("").astype(str) if "role_serv" in df.columns else pd.Series("", index=df.index)
    is_attacker = role_cli.str.contains("attacker", case=False, na=False) | role_serv.str.contains("attacker", case=False, na=False) | src_ip.eq("192.168.130.77") | dst_ip.eq("192.168.130.77")
    is_malicious = label.str.lower().isin(MALICIOUS_LABELS)

    validation = pd.DataFrame(
        {
            "flow_id": flow_id,
            "source_file": source_name,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": protocol,
            "start_time": start_time,
            "window_id": netflow["window_id"],
            "role_cli": role_cli,
            "role_serv": role_serv,
            "network_cli": df["network_cli"].fillna("").astype(str) if "network_cli" in df.columns else "",
            "network_serv": df["network_serv"].fillna("").astype(str) if "network_serv" in df.columns else "",
            "ipv4_address_cli": df["ipv4_address_cli"].fillna("").astype(str) if "ipv4_address_cli" in df.columns else "",
            "ipv4_address_serv": df["ipv4_address_serv"].fillna("").astype(str) if "ipv4_address_serv" in df.columns else "",
            "label": label,
            "is_malicious": is_malicious.astype(bool),
            "is_attacker_flow": is_attacker.astype(bool),
            "attack_phase": "",
            "attack_phase_start": "",
            "attack_phase_end": "",
        }
    )
    return netflow, validation


def build_summary(netflow: pd.DataFrame, validation: pd.DataFrame) -> dict:
    forbidden_in_netflow = sorted(set(netflow.columns) & GROUND_TRUTH_COLUMNS)
    summary = {
        "status": "ok" if not forbidden_in_netflow else "error",
        "rows_total": int(len(netflow)),
        "rows_by_source_file": {str(k): int(v) for k, v in netflow["source_file"].value_counts().sort_index().items()},
        "min_timestamp": str(netflow["start_time"].min()),
        "max_timestamp": str(netflow["start_time"].max()),
        "windows_total": int(netflow["window_id"].nunique()),
        "window_size_seconds": WINDOW_SECONDS,
        "netflowCsv": str(NETFLOW_CSV),
        "validationCsv": str(VALIDATION_CSV),
        "summaryJson": str(SUMMARY_JSON),
        "netflow_columns": list(netflow.columns),
        "validation_only_columns": [column for column in validation.columns if column not in {"flow_id", "source_file", "src_ip", "dst_ip", "dst_port", "protocol", "start_time", "window_id"}],
        "removed_ground_truth_columns_from_netflow": sorted(GROUND_TRUTH_COLUMNS),
        "forbidden_columns_in_netflow": forbidden_in_netflow,
        "unique_src_ips": int(netflow["src_ip"].nunique()),
        "unique_dst_ips": int(netflow["dst_ip"].nunique()),
        "unique_relation_keys": int(netflow["relation_key"].nunique()),
        "active_src_ips_bytes_gt0": int(netflow.loc[netflow["total_bytes"] > 0, "src_ip"].nunique()),
        "bytes_total": int(netflow["total_bytes"].sum()),
        "total_packets": int(netflow["total_packets"].sum()),
        "validation": "NETFLOW FOX PREPARATION OK" if not forbidden_in_netflow else "NETFLOW FOX PREPARATION FAIL",
    }
    return summary


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    netflows = []
    validations = []
    for source_name, path, protocol, is_complete_tcp in RAW_SOURCES:
        netflow, validation = normalize_source(source_name, path, protocol, is_complete_tcp)
        netflows.append(netflow)
        validations.append(validation)

    netflow_all = pd.concat(netflows, ignore_index=True).sort_values(["start_time", "source_file", "original_row_id"]).reset_index(drop=True)
    validation_all = pd.concat(validations, ignore_index=True)
    validation_all = validation_all.set_index("flow_id").loc[netflow_all["flow_id"]].reset_index()

    netflow_all.to_csv(NETFLOW_CSV, index=False)
    validation_all.to_csv(VALIDATION_CSV, index=False)
    summary = build_summary(netflow_all, validation_all)
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(summary, indent=2, ensure_ascii=False))

    if summary["status"] != "ok":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
