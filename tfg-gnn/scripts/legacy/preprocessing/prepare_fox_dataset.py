from pathlib import Path
import json
import sys
import pandas as pd


ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.common.network_scope import classify_ip, classify_service, load_network_scope_config

RAW_DIR = ROOT / "data" / "raw" / "fox"
PROCESSED_DIR = ROOT / "data" / "processed" / "fox"
GRAPHIDS_DIR = ROOT / "data" / "graphids" / "AIT-FOX-v1"
GNN_DIR = ROOT / "data" / "gnn"


FIRST_ATTACK_TS = pd.Timestamp("2022-01-17 09:04:46")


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


ATTACK_PHASES = [
    ("service_stop", "2022-01-17 09:04:46", "2022-01-17 09:04:48"),
    ("dnsteal", "2022-01-17 09:04:48", "2022-01-17 10:00:00"),
    ("network_scans", "2022-01-18 11:59:00", "2022-01-18 12:17:00"),
    ("service_scans", "2022-01-18 12:17:00", "2022-01-18 12:17:47"),
    ("wpscan", "2022-01-18 12:17:47", "2022-01-18 12:18:30"),
    ("dirb", "2022-01-18 12:18:30", "2022-01-18 12:38:00"),
    ("webshell", "2022-01-18 12:38:00", "2022-01-18 12:38:30"),
    ("cracking", "2022-01-18 12:38:30", "2022-01-18 13:13:50"),
    ("reverse_shell", "2022-01-18 13:13:50", "2022-01-18 13:14:30"),
    ("privilege_escalation", "2022-01-18 13:14:30", "2022-01-18 13:14:53"),
]

ATTACK_INTERVALS = [
    (name, pd.Timestamp(start), pd.Timestamp(end))
    for name, start, end in ATTACK_PHASES
]


def to_numeric(series):
    return pd.to_numeric(series, errors="coerce").fillna(0)


def require_columns(df, required_columns, source_name):
    missing = [col for col in required_columns if col not in df.columns]
    if missing:
        raise ValueError(f"{source_name} is missing columns: {missing}")


def assign_attack_phase_by_time(timestamp):
    if pd.isna(timestamp):
        return "unknown"

    for phase_name, start, end in ATTACK_INTERVALS:
        if start <= timestamp < end:
            return phase_name

    return "benign_time"


def window_overlaps_attack(window_start, window_end):
    if pd.isna(window_start) or pd.isna(window_end):
        return False

    for _, phase_start, phase_end in ATTACK_INTERVALS:
        if window_start < phase_end and window_end > phase_start:
            return True

    return False


def normalize_tcp(path, flow_source):
    df = pd.read_csv(path)

    required_columns = [
        "#15#c_ip:1",
        "c_port:2",
        "c_pkts_all:3",
        "c_bytes_all:9",
        "s_ip:15",
        "s_port:16",
        "s_pkts_all:17",
        "s_bytes_all:23",
        "durat:31",
        "timestamp",
        "role_cli",
        "network_cli",
        "role_serv",
        "network_serv",
        "label",
    ]

    require_columns(df, required_columns, flow_source)

    out = pd.DataFrame()

    out["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    out["src_ip"] = df["#15#c_ip:1"].astype(str)
    out["dst_ip"] = df["s_ip:15"].astype(str)

    out["src_port"] = to_numeric(df["c_port:2"]).astype("int64")
    out["dst_port"] = to_numeric(df["s_port:16"]).astype("int64")

    out["proto"] = "tcp"

    out["bytes"] = (
        to_numeric(df["c_bytes_all:9"])
        + to_numeric(df["s_bytes_all:23"])
    ).astype("int64")

    out["packets"] = (
        to_numeric(df["c_pkts_all:3"])
        + to_numeric(df["s_pkts_all:17"])
    ).astype("int64")

    out["duration"] = to_numeric(df["durat:31"])

    out["flow_source"] = flow_source

    out["role_cli"] = df["role_cli"].fillna("unknown").astype(str)
    out["role_serv"] = df["role_serv"].fillna("unknown").astype(str)

    out["network_cli"] = df["network_cli"].fillna("unknown").astype(str)
    out["network_serv"] = df["network_serv"].fillna("unknown").astype(str)

    out["label_raw"] = df["label"].fillna("unknown").astype(str)

    return out


def normalize_udp(path, flow_source):
    df = pd.read_csv(path)

    required_columns = [
        "#c_ip:1",
        "c_port:2",
        "c_durat:4",
        "c_bytes_all:5",
        "c_pkts_all:6",
        "s_ip:10",
        "s_port:11",
        "s_durat:13",
        "s_bytes_all:14",
        "s_pkts_all:15",
        "timestamp",
        "role_cli",
        "network_cli",
        "role_serv",
        "network_serv",
        "label",
    ]

    require_columns(df, required_columns, flow_source)

    out = pd.DataFrame()

    out["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    out["src_ip"] = df["#c_ip:1"].astype(str)
    out["dst_ip"] = df["s_ip:10"].astype(str)

    out["src_port"] = to_numeric(df["c_port:2"]).astype("int64")
    out["dst_port"] = to_numeric(df["s_port:11"]).astype("int64")

    out["proto"] = "udp"

    out["bytes"] = (
        to_numeric(df["c_bytes_all:5"])
        + to_numeric(df["s_bytes_all:14"])
    ).astype("int64")

    out["packets"] = (
        to_numeric(df["c_pkts_all:6"])
        + to_numeric(df["s_pkts_all:15"])
    ).astype("int64")

    out["duration"] = pd.concat(
        [
            to_numeric(df["c_durat:4"]),
            to_numeric(df["s_durat:13"]),
        ],
        axis=1,
    ).max(axis=1)

    out["flow_source"] = flow_source

    out["role_cli"] = df["role_cli"].fillna("unknown").astype(str)
    out["role_serv"] = df["role_serv"].fillna("unknown").astype(str)

    out["network_cli"] = df["network_cli"].fillna("unknown").astype(str)
    out["network_serv"] = df["network_serv"].fillna("unknown").astype(str)

    out["label_raw"] = df["label"].fillna("unknown").astype(str)

    return out


def build_normalized_dataset():
    files = {
        "tcp_complete": RAW_DIR / "tcp_complete.csv",
        "tcp_nocomplete": RAW_DIR / "tcp_nocomplete.csv",
        "udp_complete": RAW_DIR / "udp_complete.csv",
    }

    for name, path in files.items():
        if not path.exists():
            raise FileNotFoundError(f"Missing file: {path}")

    print("Reading TCP complete...")
    tcp_complete = normalize_tcp(files["tcp_complete"], "tcp_complete")

    print("Reading TCP incomplete...")
    tcp_nocomplete = normalize_tcp(files["tcp_nocomplete"], "tcp_nocomplete")

    print("Reading UDP complete...")
    udp_complete = normalize_udp(files["udp_complete"], "udp_complete")

    print("Combining datasets...")
    df = pd.concat(
        [tcp_complete, tcp_nocomplete, udp_complete],
        ignore_index=True,
    )

    print("Cleaning timestamps...")
    before_drop = len(df)
    df = df.dropna(subset=["timestamp"])
    after_drop = len(df)

    if before_drop != after_drop:
        print(f"Dropped rows without valid timestamp: {before_drop - after_drop}")

    print("Sorting by timestamp...")
    df = df.sort_values("timestamp").reset_index(drop=True)

    print("Creating flow_id...")
    df.insert(
        0,
        "flow_id",
        [f"fox_flow_{i:09d}" for i in range(1, len(df) + 1)],
    )

    print("Creating 1-minute time windows...")
    df["windowStart"] = df["timestamp"].dt.floor("min")
    df["windowEnd"] = df["windowStart"] + pd.Timedelta(minutes=1)
    df["windowId"] = "fox_" + df["windowStart"].dt.strftime("%Y%m%d_%H%M%S")

    print("Adding derived labels...")
    df["is_malicious_label"] = df["label_raw"].isin(MALICIOUS_LABELS)

    df["is_attacker_flow"] = (
        df["role_cli"].eq("attacker_0")
        | df["role_serv"].eq("attacker_0")
    )

    df["attackPhaseByTime"] = df["timestamp"].apply(assign_attack_phase_by_time)

    df["isAttackWindow"] = [
        window_overlaps_attack(start, end)
        for start, end in zip(df["windowStart"], df["windowEnd"])
    ]

    df["train_eligible"] = (
        (df["timestamp"] < FIRST_ATTACK_TS)
        & (~df["is_malicious_label"])
        & (~df["is_attacker_flow"])
    )

    column_order = [
        "flow_id",
        "timestamp",
        "windowId",
        "windowStart",
        "windowEnd",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "proto",
        "bytes",
        "packets",
        "duration",
        "flow_source",
        "role_cli",
        "role_serv",
        "network_cli",
        "network_serv",
        "label_raw",
        "is_malicious_label",
        "is_attacker_flow",
        "attackPhaseByTime",
        "isAttackWindow",
        "train_eligible",
    ]

    df = df[column_order]

    return df


def add_network_scope_columns(df):
    config = load_network_scope_config()
    ip_cache = {}
    service_cache = {}

    def classify_cached(ip):
        key = str(ip)
        if key not in ip_cache:
            ip_cache[key] = classify_ip(
                ip,
                metadata={},
                config=config,
            )
        return ip_cache[key]

    def classify_service_cached(ip, port, proto):
        key = (str(ip), str(port), str(proto))
        if key not in service_cache:
            service_cache[key] = classify_service(
                ip,
                port=port,
                proto=proto,
                metadata={},
                config=config,
            )
        return service_cache[key]

    src_records = []
    dst_records = []
    service_records = []
    for row in df.itertuples(index=False):
        src_records.append(classify_cached(row.src_ip))
        dst_records.append(classify_cached(row.dst_ip))
        service_records.append(
            classify_service_cached(row.dst_ip, row.dst_port, row.proto)
        )

    src_df = pd.DataFrame(src_records)
    dst_df = pd.DataFrame(dst_records)
    svc_df = pd.DataFrame(service_records)

    def optional_column(frame, name, default=""):
        if name in frame.columns:
            return frame[name].fillna(default).astype(str).values
        return pd.Series([default] * len(frame)).values

    df["srcScope"] = src_df["scope"].values
    df["dstScope"] = dst_df["scope"].values
    df["srcNetworkZone"] = src_df["networkZone"].values
    df["dstNetworkZone"] = dst_df["networkZone"].values
    df["srcIsEnterpriseAsset"] = src_df["isEnterpriseAsset"].values
    df["dstIsEnterpriseAsset"] = dst_df["isEnterpriseAsset"].values
    df["srcIsExternalEndpoint"] = src_df["isExternalEndpoint"].values
    df["dstIsExternalEndpoint"] = dst_df["isExternalEndpoint"].values
    df["srcIsSpecialEndpoint"] = src_df["isSpecialEndpoint"].values
    df["dstIsSpecialEndpoint"] = dst_df["isSpecialEndpoint"].values
    df["srcClassificationSource"] = src_df["classificationSource"].values
    df["dstClassificationSource"] = dst_df["classificationSource"].values
    df["srcContextRole"] = optional_column(src_df, "contextRole")
    df["dstContextRole"] = optional_column(dst_df, "contextRole")
    df["srcContextNetwork"] = optional_column(src_df, "contextNetwork")
    df["dstContextNetwork"] = optional_column(dst_df, "contextNetwork")
    df["srcContextSubnet"] = optional_column(src_df, "contextSubnet")
    df["dstContextSubnet"] = optional_column(dst_df, "contextSubnet")
    df["serviceScope"] = svc_df["serviceScope"].values
    df["serviceIsEnterprise"] = svc_df["isEnterpriseService"].values
    df["serviceIsExternal"] = svc_df["isExternalService"].values
    df["serviceIsSpecial"] = svc_df["isSpecialService"].values
    df["serviceClassificationSource"] = svc_df["classificationSource"].values
    df["serviceContextNetwork"] = optional_column(svc_df, "networkZone")

    return df, config


def build_graphids_dataset(df):
    graphids_df = pd.DataFrame()

    graphids_df["flow_id"] = df["flow_id"]
    graphids_df["timestamp"] = df["timestamp"]
    graphids_df["windowId"] = df["windowId"]

    graphids_df["IPV4_SRC_ADDR"] = df["src_ip"]
    graphids_df["IPV4_DST_ADDR"] = df["dst_ip"]

    graphids_df["L4_SRC_PORT"] = df["src_port"]
    graphids_df["L4_DST_PORT"] = df["dst_port"]

    graphids_df["PROTOCOL"] = df["proto"].map(
        {
            "tcp": 6,
            "udp": 17,
        }
    ).fillna(0).astype("int64")

    graphids_df["IN_BYTES"] = df["bytes"]
    graphids_df["IN_PKTS"] = df["packets"]
    graphids_df["FLOW_DURATION"] = df["duration"]

    graphids_df["flow_source"] = df["flow_source"]

    graphids_df["role_cli"] = df["role_cli"]
    graphids_df["role_serv"] = df["role_serv"]
    graphids_df["network_cli"] = df["network_cli"]
    graphids_df["network_serv"] = df["network_serv"]
    for column in [
        "srcScope",
        "dstScope",
        "srcNetworkZone",
        "dstNetworkZone",
        "srcIsEnterpriseAsset",
        "dstIsEnterpriseAsset",
        "srcIsExternalEndpoint",
        "dstIsExternalEndpoint",
        "srcIsSpecialEndpoint",
        "dstIsSpecialEndpoint",
        "srcClassificationSource",
        "dstClassificationSource",
        "srcContextRole",
        "dstContextRole",
        "srcContextNetwork",
        "dstContextNetwork",
        "srcContextSubnet",
        "dstContextSubnet",
        "serviceScope",
        "serviceIsEnterprise",
        "serviceIsExternal",
        "serviceIsSpecial",
        "serviceClassificationSource",
        "serviceContextNetwork",
    ]:
        graphids_df[column] = df[column]

    graphids_df["label_raw"] = df["label_raw"]
    graphids_df["Label"] = df["is_malicious_label"].astype("int64")
    graphids_df["Attack"] = df["attackPhaseByTime"]

    graphids_df["is_malicious_label"] = df["is_malicious_label"].astype("int64")
    graphids_df["is_attacker_flow"] = df["is_attacker_flow"].astype("int64")
    graphids_df["isAttackWindow"] = df["isAttackWindow"].astype("int64")
    graphids_df["train_eligible"] = df["train_eligible"].astype("int64")

    return graphids_df


def value_counts_dict(series):
    counts = series.value_counts(dropna=False)
    return {str(k): int(v) for k, v in counts.items()}


def build_network_scope_summary(df, config):
    src_entities = df[["src_ip", "srcScope"]].rename(columns={"src_ip": "ip", "srcScope": "scope"})
    dst_entities = df[["dst_ip", "dstScope"]].rename(columns={"dst_ip": "ip", "dstScope": "scope"})
    observed_ips = pd.concat([src_entities, dst_entities], ignore_index=True).drop_duplicates()
    services = df[["dst_ip", "dst_port", "proto", "serviceScope"]].drop_duplicates()

    return {
        "observedSrcIps": int(df["src_ip"].nunique()),
        "observedDstIps": int(df["dst_ip"].nunique()),
        "observedIpsTotal": int(observed_ips["ip"].nunique()),
        "enterpriseAssetsObserved": int(observed_ips.loc[observed_ips["scope"].eq("enterprise_asset"), "ip"].nunique()),
        "externalEndpointsObserved": int(observed_ips.loc[observed_ips["scope"].eq("external_endpoint"), "ip"].nunique()),
        "specialEndpointsObserved": int(observed_ips.loc[observed_ips["scope"].eq("special_endpoint"), "ip"].nunique()),
        "privateObserved": int(observed_ips.loc[observed_ips["scope"].eq("private_observed"), "ip"].nunique()),
        "unknownObserved": int(observed_ips.loc[observed_ips["scope"].eq("unknown_observed"), "ip"].nunique()),
        "observedServiceEndpoints": int(len(services)),
        "enterpriseServiceEndpoints": int(services["serviceScope"].eq("enterprise_service").sum()),
        "externalServiceEndpoints": int(services["serviceScope"].eq("external_service_endpoint").sum()),
        "specialServiceEndpoints": int(services["serviceScope"].eq("special_service_endpoint").sum()),
        "unknownServiceEndpoints": int(services["serviceScope"].eq("unknown_service_endpoint").sum()),
        "classificationPolicy": {
            "configPath": config.get("_config_path"),
            "fallbackPolicy": config.get("fallback_policy", {}),
            "enterpriseNetworks": config.get("enterprise_networks", []),
            "externalNetworkNames": config.get("external_network_names", []),
            "specialNetworkNames": config.get("special_network_names", []),
        },
    }


def build_summary(df, graphids_df, output_neo4j, output_graphids, network_scope_config):
    summary = {
        "status": "ok",
        "rows_total": int(len(df)),
        "rows_graphids": int(len(graphids_df)),
        "timestamp_min": str(df["timestamp"].min()),
        "timestamp_max": str(df["timestamp"].max()),
        "windows_total": int(df["windowId"].nunique()),
        "rows_by_source": value_counts_dict(df["flow_source"]),
        "labels": value_counts_dict(df["label_raw"]),
        "attack_phase_by_time": value_counts_dict(df["attackPhaseByTime"]),
        "malicious_flows": int(df["is_malicious_label"].sum()),
        "attacker_flows": int(df["is_attacker_flow"].sum()),
        "attack_windows": int(df.loc[df["isAttackWindow"], "windowId"].nunique()),
        "train_eligible_flows": int(df["train_eligible"].sum()),
        "networkScopeSummary": build_network_scope_summary(df, network_scope_config),
        "outputs": {
            "neo4j_csv": str(output_neo4j),
            "graphids_csv": str(output_graphids),
        },
    }

    return summary


def main():
    print("ROOT:", ROOT)
    print("RAW_DIR:", RAW_DIR)

    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    GRAPHIDS_DIR.mkdir(parents=True, exist_ok=True)
    GNN_DIR.mkdir(parents=True, exist_ok=True)

    df = build_normalized_dataset()
    df, network_scope_config = add_network_scope_columns(df)

    graphids_df = build_graphids_dataset(df)

    output_neo4j = PROCESSED_DIR / "tstat_etiquetado.csv"
    output_graphids = GRAPHIDS_DIR / "AIT-FOX-v1.csv"
    output_summary = GNN_DIR / "preprocessing_summary.json"

    print(f"Writing normalized CSV: {output_neo4j}")
    df.to_csv(output_neo4j, index=False)

    print(f"Writing GraphIDS/PyG CSV: {output_graphids}")
    graphids_df.to_csv(output_graphids, index=False)

    summary = build_summary(df, graphids_df, output_neo4j, output_graphids, network_scope_config)

    print(f"Writing summary: {output_summary}")
    with open(output_summary, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print()
    print("Preprocessing finished successfully.")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
