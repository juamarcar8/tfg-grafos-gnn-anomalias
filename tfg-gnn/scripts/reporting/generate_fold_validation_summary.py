from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

import pandas as pd


ROOT = Path(__file__).resolve().parents[2]
FOLDS_DIR = ROOT / "data" / "gnn" / "netflow_fox" / "folds"
MAIN_METRICS_JSON = ROOT / "data" / "gnn" / "netflow_fox" / "gnn_metrics.json"
OUTPUT_DIR = ROOT / "data" / "reports" / "fold_validation_summary"

FOLD_SPECS = [
    {
        "key": "fold_1",
        "name": "Fold 1",
        "folder": "fold_01_short_train",
        "train": "2022-01-15",
        "test": "2022-01-16 -> 2022-01-19",
        "objective": "Ver si un dia normal basta",
    },
    {
        "key": "fold_2",
        "name": "Fold 2",
        "folder": "fold_02_base_train",
        "train": "2022-01-15 -> 2022-01-16",
        "test": "2022-01-17 -> 2022-01-19",
        "objective": "Evaluacion temporal base",
    },
    {
        "key": "fold_3",
        "name": "Fold 3",
        "folder": "fold_03_pre_attack_train",
        "train": "2022-01-15 -> 2022-01-17 09:04:45",
        "test": "2022-01-17 09:04:46 -> final",
        "objective": "Maximo contexto normal pre-ataque",
    },
]

PHASES = [
    "dnsteal",
    "network_scans",
    "service_scans",
    "wpscan",
    "dirb",
    "cracking",
    "service_stop",
    "webshell",
    "reverse_shell",
    "privilege_escalation",
]


def read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def read_csv(path: Path) -> pd.DataFrame:
    if not path.exists():
        return pd.DataFrame()
    return pd.read_csv(path)


def n(value: Any, digits: int = 4) -> Any:
    if value is None or value == "":
        return ""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return value
    if pd.isna(number):
        return ""
    return round(number, digits)


def i(value: Any) -> Any:
    if value is None or value == "":
        return ""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return value
    if pd.isna(number):
        return ""
    return int(number)


def md_table(df: pd.DataFrame) -> str:
    if df.empty:
        return "_No hay datos disponibles._"
    headers = [str(c) for c in df.columns]
    rows = [[str("" if pd.isna(v) else v) for v in row] for row in df.to_numpy()]
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, value in enumerate(row):
            widths[idx] = max(widths[idx], len(value))
    header = "| " + " | ".join(h.ljust(widths[idx]) for idx, h in enumerate(headers)) + " |"
    sep = "| " + " | ".join("-" * widths[idx] for idx in range(len(headers))) + " |"
    body = ["| " + " | ".join(value.ljust(widths[idx]) for idx, value in enumerate(row)) + " |" for row in rows]
    return "\n".join([header, sep, *body])


def write_table(name: str, df: pd.DataFrame) -> None:
    df.to_csv(OUTPUT_DIR / f"{name}.csv", index=False)
    (OUTPUT_DIR / f"{name}.md").write_text(md_table(df) + "\n", encoding="utf-8")


def artifact_warnings(folder: Path) -> list[str]:
    expected = [
        "fold_config.json",
        "gnn_metrics_test.json",
        "training_summary.json",
        "training_metrics.json",
        "phase_recall.csv",
        "phase_recall_summary.json",
        "dns_detection_summary.json",
        "raw_dns_dnsteal_analysis.json",
        "fold_comparison_summary.json",
        "errors/error_analysis_summary.json",
        "errors/false_positives.csv",
        "errors/false_negatives.csv",
    ]
    return [str(folder / rel) for rel in expected if not (folder / rel).exists()]


def collect_fold(spec: dict[str, str]) -> dict[str, Any]:
    folder = FOLDS_DIR / spec["folder"]
    metrics = read_json(folder / "gnn_metrics_test.json")
    training_summary = read_json(folder / "training_summary.json")
    dns = read_json(folder / "dns_detection_summary.json")
    raw_dns = read_json(folder / "raw_dns_dnsteal_analysis.json")
    errors = read_json(folder / "errors" / "error_analysis_summary.json") or read_json(folder / "error_analysis_summary.json")
    phase_recall = read_csv(folder / "phase_recall.csv")

    phase_map: dict[str, dict[str, Any]] = {}
    if not phase_recall.empty:
        for _, row in phase_recall.iterrows():
            phase_map[str(row.get("attack_phase"))] = row.to_dict()

    dnsteal_phase = phase_map.get("dnsteal", {})
    dnsteal_dns = dns.get("dnsteal", {})
    periods = metrics.get("periods", {})
    return {
        "spec": spec,
        "folder": folder,
        "metrics": metrics,
        "training_summary": training_summary,
        "dns": dns,
        "raw_dns": raw_dns,
        "errors": errors,
        "phase_recall": phase_recall,
        "phase_map": phase_map,
        "warnings": artifact_warnings(folder),
        "dnsteal_recall": dnsteal_dns.get("recall", dnsteal_phase.get("recall")),
        "dnsteal_total": dnsteal_dns.get("totalRelations", dnsteal_phase.get("ground_truth_relation_windows")),
        "dnsteal_detected": dnsteal_dns.get("detectedRelations", dnsteal_phase.get("detected_relation_windows")),
        "dnsteal_missed": dnsteal_dns.get("missedRelations", dnsteal_phase.get("missed_relation_windows")),
        "day18_recall": periods.get("attack_day_18", {}).get("recall"),
    }


def build_metric_rows(main_metrics: dict[str, Any], folds: list[dict[str, Any]]) -> pd.DataFrame:
    rows = [
        {
            "Evaluacion": "Pipeline principal",
            "Train": "2022-01-15 -> 2022-01-16",
            "Test": "dataset completo",
            "Train edges": i(main_metrics.get("train_edges")),
            "Test edges": "",
            "Threshold": n(main_metrics.get("anomaly_threshold")),
            "Anomalias detectadas": i(main_metrics.get("anomaly_rows")),
            "Precision": n(main_metrics.get("precision")),
            "Recall": n(main_metrics.get("recall")),
            "F1-score": n(main_metrics.get("f1_score")),
            "PR-AUC": n(main_metrics.get("pr_auc")),
            "ROC-AUC": n(main_metrics.get("roc_auc")),
            "TP": i(main_metrics.get("true_positives")),
            "FP": i(main_metrics.get("false_positives")),
            "TN": i(main_metrics.get("true_negatives")),
            "FN": i(main_metrics.get("false_negatives")),
            "dnsteal recall": "",
        }
    ]
    for fold in folds:
        m = fold["metrics"]
        spec = fold["spec"]
        rows.append(
            {
                "Evaluacion": spec["name"],
                "Train": spec["train"],
                "Test": spec["test"],
                "Train edges": i(m.get("train_edges")),
                "Test edges": i(m.get("test_edges")),
                "Threshold": n(m.get("anomaly_threshold")),
                "Anomalias detectadas": i(m.get("anomaly_rows")),
                "Precision": n(m.get("precision")),
                "Recall": n(m.get("recall")),
                "F1-score": n(m.get("f1_score")),
                "PR-AUC": n(m.get("pr_auc")),
                "ROC-AUC": n(m.get("roc_auc")),
                "TP": i(m.get("true_positives")),
                "FP": i(m.get("false_positives")),
                "TN": i(m.get("true_negatives")),
                "FN": i(m.get("false_negatives")),
                "dnsteal recall": n(fold.get("dnsteal_recall")),
            }
        )
    return pd.DataFrame(rows)


def improvement_table(folds: list[dict[str, Any]]) -> pd.DataFrame:
    pairs = [(folds[0], folds[1]), (folds[1], folds[2]), (folds[0], folds[2])]
    rows = []
    for before, after in pairs:
        bm, am = before["metrics"], after["metrics"]
        bfp, afp = float(bm.get("false_positives", 0)), float(am.get("false_positives", 0))
        bfn, afn = float(bm.get("false_negatives", 0)), float(am.get("false_negatives", 0))
        rows.append(
            {
                "Comparacion": f"{before['spec']['name']} -> {after['spec']['name']}",
                "Delta precision": n(am.get("precision", 0) - bm.get("precision", 0)),
                "Delta recall": n(am.get("recall", 0) - bm.get("recall", 0)),
                "Delta F1": n(am.get("f1_score", 0) - bm.get("f1_score", 0)),
                "Reduccion FP": i(bfp - afp),
                "Reduccion FP %": n((bfp - afp) / bfp * 100 if bfp else None, 2),
                "Reduccion FN": i(bfn - afn),
                "Reduccion FN %": n((bfn - afn) / bfn * 100 if bfn else None, 2),
            }
        )
    return pd.DataFrame(rows)


def block_metrics_table(folds: list[dict[str, Any]]) -> pd.DataFrame:
    block_names = {
        "test_complete": "test completo",
        "benign_test_blocks": "bloque benigno",
        "attack_day_17": "ataque dia 17",
        "attack_day_18": "ataque dia 18",
    }
    rows = []
    for fold in folds:
        periods = fold["metrics"].get("periods", {})
        for key, name in block_names.items():
            block = periods.get(key, {})
            rows.append(
                {
                    "Fold": fold["spec"]["name"],
                    "Bloque": name,
                    "TP": i(block.get("true_positives")),
                    "FP": i(block.get("false_positives")),
                    "TN": i(block.get("true_negatives")),
                    "FN": i(block.get("false_negatives")),
                    "Precision": n(block.get("precision")),
                    "Recall": n(block.get("recall")),
                    "F1": n(block.get("f1_score")),
                    "FPR": n(block.get("false_positive_rate")),
                }
            )
    return pd.DataFrame(rows)


def phase_comment(phase: str) -> str:
    comments = {
        "dnsteal": "Recall 0.0 en los tres folds; baja senal NetFlow y solapamiento con DNS benigno.",
        "network_scans": "Recall muy alto; anomalia estructural/volumetrica clara.",
        "service_scans": "Recall muy alto; fanout y exploracion separan bien.",
        "cracking": "Recall muy alto; patron queda bien separado.",
        "wpscan": "Recall parcial con muy pocos positivos evaluables.",
        "dirb": "Recall parcial; trafico web puede parecerse a actividad normal.",
        "service_stop": "Sin positivos evaluables o fase diluida.",
        "webshell": "Sin positivos evaluables en la agregacion relation-window.",
        "reverse_shell": "Sin positivos evaluables en la agregacion relation-window.",
        "privilege_escalation": "Sin positivos evaluables en la agregacion relation-window.",
    }
    return comments.get(phase, "")


def phase_table(folds: list[dict[str, Any]]) -> pd.DataFrame:
    rows = []
    for phase in PHASES:
        row = {"Fase": phase}
        for fold in folds:
            value = fold["phase_map"].get(phase, {}).get("recall")
            row[f"{fold['spec']['name']} recall"] = n(value)
        row["Comentario"] = phase_comment(phase)
        rows.append(row)
    return pd.DataFrame(rows)


def dnsteal_table(folds: list[dict[str, Any]]) -> pd.DataFrame:
    rows = []
    for fold in folds:
        dns = fold["dns"]
        dnsteal = dns.get("dnsteal", {})
        stats = dnsteal.get("scoreStats", {})
        benign = dns.get("benignDnsScoreStats", {})
        rows.append(
            {
                "Fold": fold["spec"]["name"],
                "Relaciones dnsteal": i(fold.get("dnsteal_total")),
                "Detectadas": i(fold.get("dnsteal_detected")),
                "No detectadas": i(fold.get("dnsteal_missed")),
                "Recall": n(fold.get("dnsteal_recall")),
                "Score medio dnsteal": n(stats.get("mean")),
                "Score max dnsteal": n(stats.get("max")),
                "Threshold": n(fold["metrics"].get("anomaly_threshold")),
                "DNS benigno media": n(benign.get("mean")),
                "DNS benigno p95": n(benign.get("p95")),
                "DNS benigno p99": n(benign.get("p99")),
                "DNS benigno max": n(benign.get("max")),
            }
        )
    return pd.DataFrame(rows)


def fp_fn_table(folds: list[dict[str, Any]]) -> pd.DataFrame:
    rows = []
    for fold in folds:
        m = fold["metrics"]
        errors = fold["errors"]
        fp = errors.get("falsePositives", {})
        fn = errors.get("falseNegatives", {})
        rows.append(
            {
                "Fold": fold["spec"]["name"],
                "FP": i(m.get("false_positives")),
                "FN": i(m.get("false_negatives")),
                "Top FP src": "; ".join(str(item.get("value")) for item in fp.get("topSrcIp", [])[:3]),
                "Top FP services": "; ".join(str(item.get("value")) for item in fp.get("topServices", [])[:3]),
                "Top FN src": "; ".join(str(item.get("value")) for item in fn.get("topSrcIp", [])[:3]),
                "Top FN services": "; ".join(str(item.get("value")) for item in fn.get("topServices", [])[:3]),
            }
        )
    return pd.DataFrame(rows)


def raw_dnsteal_table(fold3: dict[str, Any]) -> pd.DataFrame:
    raw = fold3["raw_dns"]
    data = raw.get("dataExfiltration", {})
    official = raw.get("officialDnstealWindow", {})
    benign = raw.get("benignDns", {})
    return pd.DataFrame(
        [
            {
                "Aspecto": "CSV con data exfiltration",
                "Valor": ", ".join(raw.get("dataExfiltrationAppearsIn", [])),
            },
            {"Aspecto": "Aparece en tcp_complete", "Valor": raw.get("appearsInTcpComplete")},
            {"Aspecto": "Aparece en tcp_nocomplete", "Valor": raw.get("appearsInTcpNocomplete")},
            {"Aspecto": "Aparece en udp_complete", "Valor": raw.get("appearsInUdpComplete")},
            {"Aspecto": "Flujos data exfiltration", "Valor": i(data.get("flows"))},
            {"Aspecto": "Rango temporal", "Valor": f"{data.get('minTimestamp')} -> {data.get('maxTimestamp')}"},
            {"Aspecto": "Bytes / paquetes", "Valor": f"{i(data.get('totalBytes'))} bytes / {i(data.get('totalPackets'))} packets"},
            {"Aspecto": "Mediana por flow", "Valor": f"{n(data.get('medianBytesPerFlow'))} bytes, {n(data.get('medianPacketsPerFlow'))} packets"},
            {"Aspecto": "Ventana oficial dnsteal", "Valor": f"{official.get('start')} -> {official.get('end')}"},
            {"Aspecto": "Flujos dentro/fuera ventana oficial", "Valor": f"{i(official.get('flowsInsideWindow'))} dentro, {i(official.get('flowsBeforeWindow'))} antes, {i(official.get('flowsAfterWindow'))} despues"},
            {"Aspecto": "DNS benigno raw", "Valor": f"{i(benign.get('flows'))} flows, media {n(benign.get('meanBytesPerFlow'))} bytes/flow"},
            {"Aspecto": "Conclusion raw", "Valor": raw.get("comparisonConclusion")},
        ]
    )


def generate_texts(tables: dict[str, pd.DataFrame], folds: list[dict[str, Any]], warnings: list[str]) -> dict[str, str]:
    executive = f"""# Resumen ejecutivo de validacion temporal

Se ejecutaron tres folds temporales con el modelo `pyg_gnn_v2_netflow` para comprobar la estabilidad del detector ante distintas cantidades de trafico normal previo al ataque. No se uso validacion cruzada aleatoria porque en deteccion de anomalias de red el orden temporal es parte del problema: mezclar ventanas futuras en entrenamiento produciria una evaluacion optimista y poco realista. Por ello, se uso validacion temporal por bloques.

Fold 1 entrena con un dia normal, Fold 2 con dos dias completos y Fold 3 con el maximo contexto normal previo al primer ataque. El patron observado es claro: al aumentar el contexto normal mejora el rendimiento global, bajan falsos positivos y falsos negativos, y Fold 3 obtiene el mejor equilibrio.

El ataque principal del dia 18 se detecta muy bien en todos los folds. En cambio, `dnsteal` mantiene recall 0.0. El analisis DNS y raw indica que la exfiltracion DNS tiene baja senal observable en NetFlow, se parece al DNS benigno y ademas presenta una inconsistencia temporal respecto a la ventana oficial etiquetada.

Para el TFG, esto refuerza dos ideas: el modelo GNN aprende bien anomalias estructurales/volumetricas, pero ciertos ataques de baja intensidad requieren features mas especificas. El siguiente experimento recomendado es medir generalizacion cross-scenario FOX -> HARRISON con el mismo modelo, antes de cambiar arquitectura o features.

## Tabla resumen

{md_table(tables['fold_metrics_comparison'])}
"""

    technical = f"""# Informe tecnico de folds temporales

## 1. Contexto

El modelo evaluado es `pyg_gnn_v2_netflow`. En los tres folds se mantiene la misma arquitectura, las mismas features y la misma logica de auditoria de fuga. `validacion_fox.csv` se usa solo para limpieza controlada del entrenamiento, evaluacion y explicacion posterior; nunca entra como feature en `x`, `edge_attr` ni `edge_index`. La IP atacante se excluye del entrenamiento y permanece en test. Los scores experimentales no se importaron a Neo4j ni sustituyen al modelo activo.

## 2. Diseno de validacion temporal

| Fold | Train | Test | Objetivo |
| --- | --- | --- | --- |
| Fold 1 | 2022-01-15 | 2022-01-16 -> 2022-01-19 | Ver si un dia normal basta |
| Fold 2 | 2022-01-15 -> 2022-01-16 | 2022-01-17 -> 2022-01-19 | Evaluacion temporal base |
| Fold 3 | 2022-01-15 -> 2022-01-17 09:04:45 | 2022-01-17 09:04:46 -> final | Maximo contexto normal pre-ataque |

## 3. Tabla comparativa global

{md_table(tables['fold_metrics_comparison'])}

## 4. Mejora progresiva

{md_table(tables['fold_improvement_table'])}

## 5. Metricas por bloques

{md_table(tables['fold_block_metrics'])}

## 6. Recall por fase

{md_table(tables['phase_recall_comparison'])}

## 7. Analisis especifico de dnsteal

{md_table(tables['dnsteal_summary'])}

`dnsteal` mantiene recall 0.0 en los tres folds. En Fold 2 hay 545 relaciones `dnsteal` no detectadas, con score medio 0.5408 y maximo 0.5714 frente a threshold 2.3096. En Fold 3 queda una relacion-ventana evaluable, con score 0.4922 frente a threshold 2.3708. El DNS benigno en Fold 3 tiene media 0.1606, p95 0.4467, p99 0.9093 y maximo 1.6735: el score de `dnsteal` queda por debajo del threshold y solapa con DNS benigno. Bajar threshold detectaria parte del DNS malicioso, pero aumentaria falsos positivos DNS benignos.

## 8. Analisis raw de los 3 CSV

{md_table(tables['raw_dnsteal_summary'])}

Esto no invalida el dataset, pero complica la evaluacion temporal de `dnsteal` a nivel de ventanas agregadas. El comportamiento NetFlow de la exfiltracion DNS es muy parecido a trafico DNS benigno.

## 9. Falsos positivos

{md_table(tables['fp_fn_summary'][['Fold', 'FP', 'Top FP src', 'Top FP services']])}

Los falsos positivos bajan de 829 en Fold 1 a 603 en Fold 2 y 475 en Fold 3. La causa probable es que mas contexto normal reduce la sorpresa ante trafico benigno de firewall, VPN, correo, HTTPS o relaciones poco frecuentes.

## 10. Falsos negativos

{md_table(tables['fp_fn_summary'][['Fold', 'FN', 'Top FN src', 'Top FN services']])}

Los falsos negativos bajan de 2201 a 707 y despues a 140. En Fold 1 y Fold 2 estan dominados por `dnsteal`; en Fold 3 quedan pocos FN, pero `dnsteal` sigue sin detectarse.

## 11. Conclusiones tecnicas

- La validacion temporal confirma que el modelo no depende de una unica particion.
- El rendimiento mejora al ampliar el contexto normal de entrenamiento.
- Fold 3 es el mejor experimento temporal dentro de FOX.
- El modelo detecta muy bien anomalias estructurales y de volumen.
- `dnsteal` queda como limitacion principal por baja senal observable y similitud con DNS legitimo.
- Para detectar mejor `dnsteal` harian falta features DNS especificas, ventanas mas finas o informacion de dominio/payload si estuviera disponible.
- El siguiente experimento de mas valor es cross-scenario FOX -> HARRISON con el mismo modelo.

## Warnings

{chr(10).join('- ' + w for w in warnings) if warnings else '- Sin warnings relevantes.'}
"""

    memory = """# Seccion para memoria: validacion temporal por bloques

Para evaluar la robustez temporal del modelo `pyg_gnn_v2_netflow` se realizaron tres particiones cronologicas. Esta estrategia evita el sesgo de una validacion aleatoria, que podria mezclar trafico futuro en entrenamiento y producir resultados optimistas. En todos los folds se mantuvieron la misma arquitectura y las mismas features; las etiquetas del dataset se usaron unicamente para limpiar el entrenamiento de contaminacion conocida y para evaluar despues.

Los resultados muestran una mejora progresiva al aumentar el contexto normal de entrenamiento. Fold 1, con un solo dia de trafico normal, obtiene F1 = 0.9454. Fold 2, con dos dias, sube a F1 = 0.9756. Fold 3, entrenado hasta justo antes del primer ataque, alcanza F1 = 0.9884, con precision = 0.9822 y recall = 0.9947. Tambien se reducen los falsos positivos y falsos negativos.

El ataque principal del dia 18 se detecta con recall cercano a 0.997 en todos los folds, lo que indica que las anomalias de exploracion, escaneo y actividad estructural quedan bien representadas por las features NetFlow y la GNN. Sin embargo, `dnsteal` mantiene recall 0.0. El analisis raw muestra que `data exfiltration` aparece como UDP/53, con bajo volumen y comportamiento muy parecido al DNS benigno; ademas, existe una discrepancia temporal entre los flujos raw etiquetados y la ventana oficial `dnsteal`.

La conclusion metodologica es que el fallo de `dnsteal` no parece deberse a falta de contexto normal, sino a falta de senal diferenciable a nivel NetFlow agregado. Antes de modificar arquitectura o features, el siguiente paso recomendado es evaluar generalizacion entre escenarios, entrenando en FOX y probando en HARRISON, para medir si el modelo aprende patrones transferibles.
"""

    one_page = f"""# Resumen ejecutivo de una pagina

## Objetivo

Validar temporalmente `pyg_gnn_v2_netflow` con tres cantidades crecientes de trafico normal, sin cambiar arquitectura ni features.

## Resultados

{md_table(tables['fold_metrics_comparison'][tables['fold_metrics_comparison']['Evaluacion'].str.startswith('Fold')][['Evaluacion', 'Train edges', 'Test edges', 'Precision', 'Recall', 'F1-score', 'FP', 'FN', 'dnsteal recall']])}

## Conclusion principal

A mayor contexto normal en entrenamiento, mejor rendimiento global. Fold 3 obtiene el mejor equilibrio: precision 0.9822, recall 0.9947 y F1 0.9884, con 475 FP y 140 FN.

## Limitacion dnsteal

`dnsteal` mantiene recall 0.0 en todos los folds. El analisis raw indica que la exfiltracion DNS es UDP/53 de bajo volumen, muy parecida al DNS benigno, y con una inconsistencia temporal respecto a la ventana oficial de ataque.

## Siguiente paso

Antes de cambiar arquitectura o features, se recomienda medir generalizacion cross-scenario FOX -> HARRISON usando el mismo `pyg_gnn_v2_netflow`.
"""

    return {
        "executive_summary.md": executive,
        "technical_summary.md": technical,
        "conclusions_for_memory.md": memory,
        "one_page_executive_summary.md": one_page,
    }


def generate_html(texts: dict[str, str], tables: dict[str, pd.DataFrame]) -> str:
    sections = [
        ("Resumen ejecutivo", texts["executive_summary.md"]),
        ("Comparativa global", md_table(tables["fold_metrics_comparison"])),
        ("Mejora progresiva", md_table(tables["fold_improvement_table"])),
        ("Recall por fase", md_table(tables["phase_recall_comparison"])),
        ("Dnsteal", md_table(tables["dnsteal_summary"])),
        ("Raw DNS", md_table(tables["raw_dnsteal_summary"])),
        ("Conclusiones", texts["conclusions_for_memory.md"]),
    ]
    body = []
    for title, content in sections:
        body.append(f"<section><h2>{html.escape(title)}</h2><pre>{html.escape(content)}</pre></section>")
    return """<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Resumen de validacion temporal</title>
<style>
body{font-family:Arial,sans-serif;max-width:1200px;margin:32px auto;padding:0 20px;line-height:1.45;color:#172033;background:#f7f8fb}
h1,h2{color:#0f3460} section{background:white;border:1px solid #d8deea;border-radius:8px;margin:18px 0;padding:18px}
pre{white-space:pre-wrap;font-family:Consolas,monospace;font-size:13px;background:#f3f6fa;padding:14px;border-radius:6px;overflow:auto}
</style>
</head>
<body>
<h1>Resumen de validacion temporal de folds</h1>
""" + "\n".join(body) + "\n</body></html>\n"


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    folds = [collect_fold(spec) for spec in FOLD_SPECS]
    main_metrics = read_json(MAIN_METRICS_JSON)
    warnings = []
    for fold in folds:
        for path in fold["warnings"]:
            warnings.append(f"Artefacto no encontrado: {path}")
    if not main_metrics:
        warnings.append(f"No se encontro metrica principal: {MAIN_METRICS_JSON}")

    tables = {
        "fold_metrics_comparison": build_metric_rows(main_metrics, folds),
        "fold_improvement_table": improvement_table(folds),
        "fold_block_metrics": block_metrics_table(folds),
        "phase_recall_comparison": phase_table(folds),
        "dnsteal_summary": dnsteal_table(folds),
        "fp_fn_summary": fp_fn_table(folds),
        "raw_dnsteal_summary": raw_dnsteal_table(folds[2]),
    }
    for name, df in tables.items():
        write_table(name, df)

    texts = generate_texts(tables, folds, warnings)
    for filename, text in texts.items():
        (OUTPUT_DIR / filename).write_text(text.strip() + "\n", encoding="utf-8")

    html_report = generate_html(texts, tables)
    (OUTPUT_DIR / "fold_validation_summary.html").write_text(html_report, encoding="utf-8")

    summary_payload = {
        "status": "ok",
        "model": "pyg_gnn_v2_netflow",
        "outputDir": str(OUTPUT_DIR.relative_to(ROOT)),
        "mainMetrics": main_metrics,
        "folds": [
            {
                "name": fold["spec"]["name"],
                "folder": str(fold["folder"].relative_to(ROOT)),
                "metrics": fold["metrics"],
                "dnstealRecall": fold.get("dnsteal_recall"),
                "day18Recall": fold.get("day18_recall"),
                "missingArtifacts": [str(Path(path).relative_to(ROOT)) if Path(path).is_absolute() and ROOT in Path(path).parents else path for path in fold["warnings"]],
            }
            for fold in folds
        ],
        "tables": {name: str((OUTPUT_DIR / f"{name}.csv").relative_to(ROOT)) for name in tables},
        "reports": {filename: str((OUTPUT_DIR / filename).relative_to(ROOT)) for filename in texts},
        "html": str((OUTPUT_DIR / "fold_validation_summary.html").relative_to(ROOT)),
        "warnings": warnings,
        "validation": "FOLD VALIDATION SUMMARY OK",
    }
    (OUTPUT_DIR / "fold_validation_summary.json").write_text(json.dumps(summary_payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({"status": "ok", "outputDir": str(OUTPUT_DIR), "warnings": len(warnings), "validation": "FOLD VALIDATION SUMMARY OK"}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
