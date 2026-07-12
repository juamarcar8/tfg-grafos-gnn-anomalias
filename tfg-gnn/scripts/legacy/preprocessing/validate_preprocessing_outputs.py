from pathlib import Path
import json
import sys
import pandas as pd


MAIN_CSV = Path("data/processed/fox/tstat_etiquetado.csv")
GNN_CSV = Path("data/graphids/AIT-FOX-v1/AIT-FOX-v1.csv")
SUMMARY_JSON = Path("data/gnn/preprocessing_summary.json")

EXPECTED_MAIN_ROWS = 351908
EXPECTED_WINDOWS = 6864

EXPECTED_SOURCES = {
    "tcp_complete": 184521,
    "udp_complete": 119091,
    "tcp_nocomplete": 48296,
}

EXPECTED_MAIN_COLUMNS = [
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

EXPECTED_GNN_COLUMNS = [
    "flow_id",
    "timestamp",
    "windowId",
    "IPV4_SRC_ADDR",
    "IPV4_DST_ADDR",
    "L4_SRC_PORT",
    "L4_DST_PORT",
    "PROTOCOL",
    "IN_BYTES",
    "IN_PKTS",
    "FLOW_DURATION",
    "flow_source",
    "role_cli",
    "role_serv",
    "network_cli",
    "network_serv",
    "label_raw",
    "Label",
    "Attack",
    "is_malicious_label",
    "is_attacker_flow",
    "isAttackWindow",
    "train_eligible",
]


def as_bool(series):
    if series.dtype == bool:
        return series

    return series.astype(str).str.lower().map(
        {
            "true": True,
            "false": False,
            "1": True,
            "0": False,
        }
    )


errors = []
warnings = []


def check(condition, message):
    if not condition:
        errors.append(message)


def warn(condition, message):
    if not condition:
        warnings.append(message)


print("Validando existencia de ficheros...")

for path in [MAIN_CSV, GNN_CSV, SUMMARY_JSON]:
    check(path.exists(), f"No existe el fichero: {path}")
    if path.exists():
        check(path.stat().st_size > 0, f"El fichero está vacío: {path}")

if errors:
    print("\nERRORES:")
    for error in errors:
        print(f" - {error}")
    sys.exit(1)


print("Leyendo ficheros...")

df = pd.read_csv(
    MAIN_CSV,
    parse_dates=["timestamp", "windowStart", "windowEnd"],
)

gnn_df = pd.read_csv(
    GNN_CSV,
    parse_dates=["timestamp"],
)

with open(SUMMARY_JSON, "r", encoding="utf-8") as f:
    summary = json.load(f)


print("Normalizando tipos booleanos...")

for col in ["is_malicious_label", "is_attacker_flow", "isAttackWindow", "train_eligible"]:
    df[col] = as_bool(df[col])

for col in ["is_malicious_label", "is_attacker_flow", "isAttackWindow", "train_eligible"]:
    gnn_df[col] = pd.to_numeric(gnn_df[col], errors="coerce").fillna(-1).astype(int)


print("Validando estructura principal...")

check(list(df.columns) == EXPECTED_MAIN_COLUMNS, "Las columnas de tstat_etiquetado.csv no coinciden con el esquema esperado.")
check(list(gnn_df.columns) == EXPECTED_GNN_COLUMNS, "Las columnas de AIT-FOX-v1.csv no coinciden con el esquema esperado.")

check(len(df) == EXPECTED_MAIN_ROWS, f"tstat_etiquetado.csv debería tener {EXPECTED_MAIN_ROWS} filas, pero tiene {len(df)}.")
check(len(gnn_df) == len(df), "AIT-FOX-v1.csv no tiene el mismo número de filas que tstat_etiquetado.csv.")

check(df["flow_id"].is_unique, "flow_id no es único.")
check(df["flow_id"].iloc[0] == "fox_flow_000000001", "El primer flow_id no es fox_flow_000000001.")
check(df["timestamp"].is_monotonic_increasing, "Los flujos no están ordenados cronológicamente por timestamp.")

critical_columns = [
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
    "label_raw",
]

for col in critical_columns:
    check(df[col].notna().all(), f"La columna {col} contiene valores nulos.")


print("Validando métricas numéricas...")

check((df["bytes"] >= 0).all(), "Existen flujos con bytes negativos.")
check((df["packets"] >= 0).all(), "Existen flujos con packets negativos.")
check((df["duration"] >= 0).all(), "Existen flujos con duration negativa.")

check(set(df["proto"].unique()) == {"tcp", "udp"}, f"Protocolos inesperados en proto: {set(df['proto'].unique())}")

tcp_mask = df["flow_source"].isin(["tcp_complete", "tcp_nocomplete"])
udp_mask = df["flow_source"].eq("udp_complete")

check(df.loc[tcp_mask, "proto"].eq("tcp").all(), "Hay flujos TCP cuyo proto no es tcp.")
check(df.loc[udp_mask, "proto"].eq("udp").all(), "Hay flujos UDP cuyo proto no es udp.")


print("Validando ventanas temporales...")

check(df["windowId"].nunique() == EXPECTED_WINDOWS, f"Se esperaban {EXPECTED_WINDOWS} ventanas, pero hay {df['windowId'].nunique()}.")

expected_window_start = df["timestamp"].dt.floor("min")
check((df["windowStart"] == expected_window_start).all(), "windowStart no coincide con timestamp.floor('min').")

expected_window_end = df["windowStart"] + pd.Timedelta(minutes=1)
check((df["windowEnd"] == expected_window_end).all(), "windowEnd no es windowStart + 1 minuto.")

expected_window_id = "fox_" + df["windowStart"].dt.strftime("%Y%m%d_%H%M%S")
check((df["windowId"] == expected_window_id).all(), "windowId no coincide con el formato esperado.")


print("Validando distribución por fichero fuente...")

source_counts = df["flow_source"].value_counts().to_dict()
check(source_counts == EXPECTED_SOURCES, f"La distribución por flow_source no coincide. Obtenido: {source_counts}")


print("Validando reglas de entrenamiento...")

first_attack_ts = pd.Timestamp("2022-01-17 09:04:46")

expected_train_eligible = (
    (df["timestamp"] < first_attack_ts)
    & (~df["is_malicious_label"])
    & (~df["is_attacker_flow"])
)

check((df["train_eligible"] == expected_train_eligible).all(), "train_eligible no coincide con la regla definida.")

check(
    (df.loc[df["train_eligible"], "timestamp"] < first_attack_ts).all(),
    "Hay flujos train_eligible posteriores o iguales al primer ataque.",
)

check(
    (~df.loc[df["train_eligible"], "is_malicious_label"]).all(),
    "Hay flujos train_eligible marcados como maliciosos.",
)

check(
    (~df.loc[df["train_eligible"], "is_attacker_flow"]).all(),
    "Hay flujos train_eligible donde participa attacker_0.",
)


print("Validando alineación entre CSV principal y CSV GNN...")

check((gnn_df["flow_id"] == df["flow_id"]).all(), "flow_id no está alineado entre ambos CSV.")
check((gnn_df["timestamp"] == df["timestamp"]).all(), "timestamp no está alineado entre ambos CSV.")
check((gnn_df["windowId"] == df["windowId"]).all(), "windowId no está alineado entre ambos CSV.")
check((gnn_df["IPV4_SRC_ADDR"] == df["src_ip"]).all(), "IPV4_SRC_ADDR no coincide con src_ip.")
check((gnn_df["IPV4_DST_ADDR"] == df["dst_ip"]).all(), "IPV4_DST_ADDR no coincide con dst_ip.")
check((gnn_df["L4_SRC_PORT"] == df["src_port"]).all(), "L4_SRC_PORT no coincide con src_port.")
check((gnn_df["L4_DST_PORT"] == df["dst_port"]).all(), "L4_DST_PORT no coincide con dst_port.")
check((gnn_df["IN_BYTES"] == df["bytes"]).all(), "IN_BYTES no coincide con bytes.")
check((gnn_df["IN_PKTS"] == df["packets"]).all(), "IN_PKTS no coincide con packets.")

expected_protocol = df["proto"].map({"tcp": 6, "udp": 17}).astype(int)
check((gnn_df["PROTOCOL"] == expected_protocol).all(), "PROTOCOL no coincide con proto.")

check((gnn_df["Label"] == df["is_malicious_label"].astype(int)).all(), "Label no coincide con is_malicious_label.")
check((gnn_df["is_malicious_label"] == df["is_malicious_label"].astype(int)).all(), "is_malicious_label no coincide entre CSVs.")
check((gnn_df["is_attacker_flow"] == df["is_attacker_flow"].astype(int)).all(), "is_attacker_flow no coincide entre CSVs.")
check((gnn_df["isAttackWindow"] == df["isAttackWindow"].astype(int)).all(), "isAttackWindow no coincide entre CSVs.")
check((gnn_df["train_eligible"] == df["train_eligible"].astype(int)).all(), "train_eligible no coincide entre CSVs.")


print("Validando summary JSON...")

check(summary.get("status") == "ok", "El summary JSON no tiene status ok.")
check(summary.get("rows_total") == len(df), "rows_total del summary no coincide.")
check(summary.get("rows_graphids") == len(gnn_df), "rows_graphids del summary no coincide.")
check(summary.get("windows_total") == df["windowId"].nunique(), "windows_total del summary no coincide.")
check(summary.get("rows_by_source") == EXPECTED_SOURCES, "rows_by_source del summary no coincide.")

check(summary.get("malicious_flows") == int(df["is_malicious_label"].sum()), "malicious_flows del summary no coincide.")
check(summary.get("attacker_flows") == int(df["is_attacker_flow"].sum()), "attacker_flows del summary no coincide.")
check(summary.get("train_eligible_flows") == int(df["train_eligible"].sum()), "train_eligible_flows del summary no coincide.")
check(summary.get("attack_windows") == int(df.loc[df["isAttackWindow"], "windowId"].nunique()), "attack_windows del summary no coincide.")


print()
print("Resumen validado:")
print(f" - Flujos totales: {len(df)}")
print(f" - Ventanas temporales: {df['windowId'].nunique()}")
print(f" - Flujos TCP completos: {source_counts.get('tcp_complete', 0)}")
print(f" - Flujos TCP incompletos: {source_counts.get('tcp_nocomplete', 0)}")
print(f" - Flujos UDP completos: {source_counts.get('udp_complete', 0)}")
print(f" - Flujos maliciosos: {int(df['is_malicious_label'].sum())}")
print(f" - Flujos con attacker_0: {int(df['is_attacker_flow'].sum())}")
print(f" - Flujos train_eligible: {int(df['train_eligible'].sum())}")
print(f" - Rango temporal: {df['timestamp'].min()} -> {df['timestamp'].max()}")


if warnings:
    print()
    print("WARNINGS:")
    for warning in warnings:
        print(f" - {warning}")


if errors:
    print()
    print("VALIDACIÓN FALLIDA")
    print("Errores encontrados:")
    for error in errors:
        print(f" - {error}")
    sys.exit(1)


print()
print("VALIDACIÓN OK: no se han detectado errores.")
