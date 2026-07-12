from pathlib import Path
import json
import subprocess
import sys

from fastapi import FastAPI, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field


# ============================================================
# API DEL PIPELINE TFG
# ============================================================
# Esta API permite que n8n orqueste scripts Python que viven
# dentro del contenedor TFG-gnn.
#
# n8n no procesa directamente CSV grandes:
# - n8n lanza la tarea.
# - TFG-gnn ejecuta Python/pandas.
# - La API devuelve a n8n un resumen en JSON.
# ============================================================

ROOT = Path(__file__).resolve().parents[2]

RAW_DIR = ROOT / "data" / "raw" / "fox"
PROCESSED_DIR = ROOT / "data" / "processed" / "fox"
GRAPHIDS_DIR = ROOT / "data" / "graphids" / "AIT-FOX-v1"
GNN_DIR = ROOT / "data" / "gnn"
NEO4J_DIR = ROOT / "data" / "neo4j"

PREPROCESSING_SUMMARY = GNN_DIR / "preprocessing_summary.json"
IMPORT_SUMMARY = NEO4J_DIR / "import_time_windows_summary.json"
GNN_SCORES_IMPORT_SUMMARY = GNN_DIR / "fox_graph" / "gnn_scores_neo4j_import_summary.json"
GRAPH_VIEWS_SUMMARY = ROOT / "data" / "analysis" / "graph_views" / "graph_views_summary.json"
ANALYSIS_REPORT_SUMMARY = ROOT / "data" / "reports" / "analysis_report" / "report_summary.json"
NETWORK_SCOPE_SUMMARY = ROOT / "data" / "analysis" / "network_scope" / "network_scope_summary.json"
NETWORK_TOPOLOGY_SUMMARY = ROOT / "data" / "analysis" / "network_topology" / "network_topology_summary.json"
NETFLOW_FOX_SUMMARY = PROCESSED_DIR / "netflow_fox_summary.json"
NETFLOW_FOX_VALIDATION_SUMMARY = PROCESSED_DIR / "netflow_fox_validation_summary.json"
NETFLOW_NEO4J_IMPORT_SUMMARY = NEO4J_DIR / "import_netflow_windows_summary.json"
NETFLOW_GNN_TRAINING_SUMMARY = ROOT / "models" / "fox_gnn_v2_netflow" / "training_summary.json"
NETFLOW_GNN_SCORES_IMPORT_SUMMARY = ROOT / "data" / "gnn" / "netflow_fox" / "gnn_scores_neo4j_import_summary.json"
GNN_DISCORD_SUMMARY = ROOT / "data" / "alerts" / "gnn_discord_summary.json"
FINAL_REPORT_SUMMARY = ROOT / "data" / "reports" / "final_report" / "report_summary.json"
NEO4J_TO_PYG_DIR = ROOT / "data" / "gnn" / "neo4j_to_pyg" / "fox_fold3"
NEO4J_TO_PYG_REPORT_DIR = ROOT / "data" / "reports" / "neo4j_to_pyg" / "fox_fold3"
NEO4J_TO_PYG_MODEL_DIR = ROOT / "models" / "neo4j_gnn_v2_netflow" / "fox_fold3_pre_attack_train"
NEO4J_TO_PYG_TRAINING_SUMMARY = NEO4J_TO_PYG_DIR / "neo4j_fold3_training_summary.json"
NEO4J_TO_PYG_EXTRACTION_SUMMARY = NEO4J_TO_PYG_DIR / "neo4j_extraction_summary.json"
NEO4J_TO_PYG_PARITY_REPORT = ROOT / "data" / "reports" / "neo4j_to_pyg" / "02_parity_report.json"
NEO4J_TO_PYG_COMPARISON_REPORT = NEO4J_TO_PYG_REPORT_DIR / "neo4j_vs_csv_fold3_comparison.md"
NEO4J_NVL_REPORT = ROOT / "data" / "reports" / "neo4j_nvl" / "interactive_report" / "index.html"

RAW_FILES = [
    RAW_DIR / "tcp_complete.csv",
    RAW_DIR / "tcp_nocomplete.csv",
    RAW_DIR / "udp_complete.csv",
]

OUTPUT_FILES = {
    "tstat_etiquetado": PROCESSED_DIR / "tstat_etiquetado.csv",
    "ait_fox_v1": GRAPHIDS_DIR / "AIT-FOX-v1.csv",
    "preprocessing_summary": PREPROCESSING_SUMMARY,
}

app = FastAPI(title="TFG Pipeline API")


class ExportGraphViewsRequest(BaseModel):
    top_n: int = Field(default=50, ge=1, le=500)
    suspicious_ip_limit: int = Field(default=20, ge=1, le=200)
    affected_services_limit: int = Field(default=20, ge=1, le=200)
    write_neo4j_cases: bool = False
    write_visual_graphs: bool = True
    include_internal_communication_maps: bool = True
    internal_map_max_edges: int = Field(default=80, ge=1, le=500)
    internal_map_top_services_per_device: int = Field(default=8, ge=1, le=100)
    internal_map_min_total_bytes: int = Field(default=1, ge=0)
    include_scenario_communication_maps: bool = True
    scenario_map_max_edges: int = Field(default=100, ge=1, le=1000)
    scenario_map_include_zero_byte_scans: bool = True
    scenario_map_include_attacker: bool = True


class GenerateAnalysisReportRequest(BaseModel):
    top_n: int = Field(default=25, ge=1, le=200)
    include_html: bool = True
    include_markdown: bool = True
    include_tables: bool = True
    include_visual_graphs: bool = True
    include_internal_communication_maps: bool = True
    include_scenario_communication_maps: bool = True


class EnrichNetworkScopeRequest(BaseModel):
    config_path: str | None = None
    update_device_labels: bool = True
    update_service_labels: bool = True


class BuildNetworkTopologyRequest(BaseModel):
    include_external_summary: bool = True
    rebuild_zone_relationships: bool = True


class ImportGnnScoresRequest(BaseModel):
    model_type: str = "edge_autoencoder_baseline"


class PrepareGnnDatasetRequest(BaseModel):
    include_pyg: bool = True
    include_pyg_v2: bool = False


class TrainGnnModelRequest(BaseModel):
    model_type: str = "edge_autoencoder_baseline"


class RunGnnInferenceRequest(BaseModel):
    model_type: str = "edge_autoencoder_baseline"


class ImportNetflowWindowsRequest(BaseModel):
    input_csv: str = "data/processed/fox/netflow_fox.csv"
    resetDatabase: bool = False
    window_size_seconds: int = 60


class TrainScoreEvaluateRequest(BaseModel):
    model_type: str = "pyg_gnn_v2_netflow"
    run_id: str | None = None
    fold_id: str | None = None
    train_start: str = "2022-01-15T00:00:00"
    train_end: str = "2022-01-16T23:59:59"
    test_start: str | None = None
    test_end: str | None = None
    exclude_ips_from_train: list[str] = Field(default_factory=lambda: ["192.168.130.77"])
    validation_csv: str = "data/processed/fox/validacion_fox.csv"
    threshold_method: str = "train_percentile"
    threshold_percentile: float = 99.0
    safe_audit_only: bool = False
    output_subdir: str | None = None
    import_to_neo4j: bool = False
    update_active_model: bool = False


class TrainFromNeo4jRequest(BaseModel):
    scenario: str = "fox"
    fold: str = "fold3"
    run_id: str | None = None
    train_start: str = "2022-01-15T00:00:00"
    train_end: str = "2022-01-17T09:04:45"
    test_start: str = "2022-01-17T09:04:46"
    test_end: str = "2022-01-19T23:59:59"
    exclude_ip: list[str] = Field(default_factory=lambda: ["192.168.130.77"])
    dry_run: bool = True
    import_scores_to_neo4j: bool = False
    epochs: int = Field(default=50, ge=1, le=500)
    patience: int = Field(default=8, ge=1, le=100)


class InferFromNeo4jRequest(BaseModel):
    scenario: str = "fox"
    model_dir: str = "models/neo4j_gnn_v2_netflow/fox_fold3_pre_attack_train"
    run_id: str | None = None
    start: str | None = None
    end: str | None = None
    threshold: float | None = None
    write_to_neo4j: bool = False
    score_property: str = "neo4jAnomalyScore"
    flag_property: str = "neo4jIsAnomaly"
    dry_run: bool = True


class ImportNetflowGnnScoresRequest(BaseModel):
    scores_csv: str = "data/gnn/netflow_fox/gnn_scores.csv"
    metrics_json: str = "data/gnn/netflow_fox/gnn_metrics.json"
    model_type: str = "pyg_gnn_v2_netflow"


class AlertGnnDiscordSummaryRequest(BaseModel):
    mode: str = "offline_summary"
    notifyAndMark: bool = False
    limit: int = Field(default=5, ge=1, le=25)


class GenerateFinalReportRequest(BaseModel):
    top_n: int = Field(default=25, ge=1, le=200)
    include_html: bool = True
    include_markdown: bool = True
    include_tables: bool = True
    include_interactive: bool = True


def file_info(path: Path):
    """
    Devuelve información básica de un archivo.
    n8n lo usa para comprobar entradas y salidas.
    """
    return {
        "path": str(path),
        "exists": path.exists(),
        "size_bytes": path.stat().st_size if path.exists() else 0,
    }


def read_json_if_exists(path: Path):
    """
    Lee un JSON si existe.
    Si no existe, devuelve None.
    """
    if not path.exists():
        return None

    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def rel_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def command_preview(relative_script_path: str, extra_args=None):
    cmd = [sys.executable, relative_script_path]
    if extra_args:
        cmd.extend(extra_args)
    return cmd


def run_python_script(relative_script_path: str, extra_args=None):
    """
    Ejecuta un script Python desde la raíz del proyecto tfg-gnn.

    Esta función centraliza la ejecución para que todos los endpoints
    funcionen igual:
    - construir comando
    - ejecutar script
    - capturar stdout/stderr
    - devolver resultado a n8n
    """
    cmd = [
        sys.executable,
        relative_script_path,
    ]

    if extra_args:
        cmd.extend(extra_args)

    result = subprocess.run(
        cmd,
        cwd=ROOT,
        capture_output=True,
        text=True,
    )

    return cmd, result


@app.get("/health")
def health():
    """
    Endpoint mínimo para comprobar que la API está viva.
    """
    return {
        "status": "ok",
        "service": "TFG-gnn",
    }


@app.get("/dataset/check-raw-fox")
def check_raw_fox():
    """
    Comprueba que existen los tres CSV raw necesarios para preparar FOX.
    """
    files = [file_info(path) for path in RAW_FILES]

    missing = [item for item in files if not item["exists"]]
    empty = [item for item in files if item["exists"] and item["size_bytes"] == 0]

    status = "ok" if not missing and not empty else "error"

    return {
        "status": status,
        "raw_dir": str(RAW_DIR),
        "files": files,
        "missing_count": len(missing),
        "empty_count": len(empty),
    }


@app.post("/dataset/prepare-netflow-fox")
def prepare_netflow_fox():
    """
    Pipeline v2: genera `netflow_fox.csv` limpio y `validacion_fox.csv`.
    El ground truth queda fuera del CSV que alimenta al modelo.
    """
    cmd, result = run_python_script("scripts/preprocessing/prepare_netflow_fox.py")
    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "prepare_netflow_fox",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )
    summary = read_json_if_exists(NETFLOW_FOX_SUMMARY)
    if summary is None:
        return JSONResponse(status_code=500, content={"status": "error", "message": f"No se encontro {NETFLOW_FOX_SUMMARY}"})
    return {
        "status": summary.get("status"),
        "step": "prepare_netflow_fox",
        "netflowCsv": summary.get("netflowCsv"),
        "validationCsv": summary.get("validationCsv"),
        "summaryJson": str(NETFLOW_FOX_SUMMARY),
        "rows_total": summary.get("rows_total"),
        "rows_by_source_file": summary.get("rows_by_source_file"),
        "windows_total": summary.get("windows_total"),
        "active_src_ips_bytes_gt0": summary.get("active_src_ips_bytes_gt0"),
        "removed_ground_truth_columns_from_netflow": summary.get("removed_ground_truth_columns_from_netflow"),
        "forbidden_columns_in_netflow": summary.get("forbidden_columns_in_netflow"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/dataset/validate-netflow-fox")
def validate_netflow_fox():
    """
    Pipeline v2: valida separación entre tráfico limpio y ground truth.
    """
    cmd, result = run_python_script("scripts/preprocessing/validate_netflow_fox.py")
    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "validate_netflow_fox",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )
    summary = read_json_if_exists(NETFLOW_FOX_VALIDATION_SUMMARY)
    if summary is None:
        return JSONResponse(status_code=500, content={"status": "error", "message": f"No se encontro {NETFLOW_FOX_VALIDATION_SUMMARY}"})
    return {
        "status": summary.get("status"),
        "step": "validate_netflow_fox",
        "netflowCsv": summary.get("netflowCsv"),
        "validationCsv": summary.get("validationCsv"),
        "rowsNetflow": summary.get("rowsNetflow"),
        "rowsValidation": summary.get("rowsValidation"),
        "forbiddenColumnsDetected": summary.get("forbiddenColumnsDetected"),
        "validationCsvUsedOnlyForEvaluation": summary.get("validationCsvUsedOnlyForEvaluation"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/dataset/prepare-fox")
def prepare_fox_dataset():
    """
    Ejecuta scripts/legacy/preprocessing/prepare_fox_dataset.py.

    Entradas:
    - data/raw/fox/tcp_complete.csv
    - data/raw/fox/tcp_nocomplete.csv
    - data/raw/fox/udp_complete.csv

    Salidas:
    - data/processed/fox/tstat_etiquetado.csv
    - data/graphids/AIT-FOX-v1/AIT-FOX-v1.csv
    - data/gnn/preprocessing_summary.json
    """
    cmd, result = run_python_script(
        "scripts/legacy/preprocessing/prepare_fox_dataset.py"
    )

    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "prepare_fox_dataset",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    summary = read_json_if_exists(PREPROCESSING_SUMMARY)

    return {
        "status": "ok",
        "step": "prepare_fox_dataset",
        "command": cmd,
        "summary": summary,
        "outputs": {
            name: file_info(path)
            for name, path in OUTPUT_FILES.items()
        },
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/dataset/validate-preprocessing")
def validate_preprocessing_outputs():
    """
    Ejecuta scripts/legacy/preprocessing/validate_preprocessing_outputs.py.

    Si el script acaba con código 0, n8n puede considerar que la
    validación del dataset ha pasado correctamente.
    """
    cmd, result = run_python_script(
        "scripts/legacy/preprocessing/validate_preprocessing_outputs.py"
    )

    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "validate_preprocessing_outputs",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    return {
        "status": "ok",
        "step": "validate_preprocessing_outputs",
        "command": cmd,
        "stdout_tail": result.stdout[-3000:],
        "stderr_tail": result.stderr[-1000:],
    }


@app.post("/neo4j/import-time-windows")
def import_time_windows(reset: bool = Query(default=True)):
    """
    Ejecuta scripts/legacy/neo4j/import_time_windows_to_neo4j.py.

    Este endpoint lo usará el Workflow 01 para importar el dataset
    normalizado a Neo4j.
    """
    extra_args = ["--reset"] if reset else []

    cmd, result = run_python_script(
        "scripts/legacy/neo4j/import_time_windows_to_neo4j.py",
        extra_args=extra_args,
    )

    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "import_time_windows_to_neo4j",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    summary = read_json_if_exists(IMPORT_SUMMARY)

    if summary is None:
        summary = {
            "status": "ok",
            "message": "Import finished but summary file was not found.",
        }

    summary["api_status"] = "ok"
    summary["stdout_tail"] = result.stdout[-2000:]

    return summary


@app.post("/neo4j/import-gnn-scores")
def import_gnn_scores_to_neo4j(request: ImportGnnScoresRequest | None = None):
    """
    Ejecuta scripts/legacy/neo4j/import_gnn_scores_to_neo4j.py.

    Endpoint de compatibilidad usado por el Workflow 06 legacy para importar
    en Neo4j los scores calculados por la inferencia GNN histórica.
    """
    request = request or ImportGnnScoresRequest()
    if request.model_type not in SUPPORTED_GNN_MODEL_TYPES:
        return JSONResponse(
            status_code=400,
            content={
                "status": "error",
                "step": "import_gnn_scores_to_neo4j",
                "message": f"model_type no soportado: {request.model_type}",
            },
        )

    cmd, result = run_python_script(
        "scripts/legacy/neo4j/import_gnn_scores_to_neo4j.py",
        extra_args=["--model-type", request.model_type],
    )

    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "import_gnn_scores_to_neo4j",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    summary = read_json_if_exists(GNN_SCORES_IMPORT_SUMMARY)

    if summary is None:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "import_gnn_scores_to_neo4j",
                "message": f"No se encontro el summary: {GNN_SCORES_IMPORT_SUMMARY}",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    return {
        "status": summary.get("status"),
        "step": "import_gnn_scores_to_neo4j",
        "modelType": summary.get("modelType"),
        "activeModelType": summary.get("activeModelType", summary.get("modelType")),
        "rowsInput": summary.get("rowsInput"),
        "relationshipsUpdated": summary.get("relationshipsUpdated"),
        "anomalyRelationshipsUpdated": summary.get("anomalyRelationshipsUpdated"),
        "anomalyRows": summary.get("anomalyRows"),
        "missingRelationships": summary.get("missingRelationships"),
        "windowsUpdated": summary.get("windowsUpdated"),
        "anomalyWindows": summary.get("anomalyWindows"),
        "maxAnomalyScore": summary.get("maxAnomalyScore"),
        "meanAnomalyScore": summary.get("meanAnomalyScore"),
        "baselinePreserved": summary.get("baselinePreserved"),
        "pygV1Preserved": summary.get("pygV1Preserved"),
        "importedPygScores": summary.get("importedPygScores"),
        "importedPygV2Scores": summary.get("importedPygV2Scores"),
        "neo4jValidation": summary.get("neo4jValidation"),
        "validation": summary.get("validation"),
        "artifacts": summary.get("artifacts"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/neo4j/enrich-network-scope")
def enrich_network_scope(request: EnrichNetworkScopeRequest):
    """
    Enriquece el grafo Neo4j actual con scope de red sin resetear datos.
    """
    extra_args = []
    if request.config_path:
        extra_args.extend(["--config-path", request.config_path])
    if not request.update_device_labels:
        extra_args.append("--no-device-labels")
    if not request.update_service_labels:
        extra_args.append("--no-service-labels")

    cmd, result = run_python_script(
        "scripts/neo4j/enrich_network_scope.py",
        extra_args=extra_args,
    )
    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "enrich_network_scope",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    summary = read_json_if_exists(NETWORK_SCOPE_SUMMARY)
    if summary is None:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "enrich_network_scope",
                "message": f"No se encontro el summary: {NETWORK_SCOPE_SUMMARY}",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    return {
        "status": summary.get("status"),
        "step": "enrich_network_scope",
        "message": "Enriquecimiento de scope de red completado correctamente.",
        "outputSummary": str(NETWORK_SCOPE_SUMMARY),
        "totalDevices": summary.get("totalDevices"),
        "observedIps": summary.get("observedIps"),
        "enterpriseAssets": summary.get("enterpriseAssets"),
        "protectedEnterpriseAssets": summary.get("protectedEnterpriseAssets"),
        "knownScenarioAssets": summary.get("knownScenarioAssets"),
        "externalEndpoints": summary.get("externalEndpoints"),
        "externalObservedEndpoints": summary.get("externalObservedEndpoints"),
        "specialEndpoints": summary.get("specialEndpoints"),
        "unknownObservedEndpoints": summary.get("unknownObservedEndpoints"),
        "totalServices": summary.get("totalServices"),
        "observedServiceEndpoints": summary.get("observedServiceEndpoints"),
        "enterpriseServices": summary.get("enterpriseServices"),
        "enterpriseServiceEndpointsObserved": summary.get("enterpriseServiceEndpointsObserved"),
        "candidateEnterpriseServices": summary.get("candidateEnterpriseServices"),
        "scannedPortEndpoints": summary.get("scannedPortEndpoints"),
        "externalServiceEndpoints": summary.get("externalServiceEndpoints"),
        "externalServices": summary.get("externalServices"),
        "specialServiceEndpoints": summary.get("specialServiceEndpoints"),
        "specialServices": summary.get("specialServices"),
        "unknownServiceEndpoints": summary.get("unknownServiceEndpoints"),
        "contradictoryDevices": summary.get("contradictoryDevices"),
        "contradictoryServices": summary.get("contradictoryServices"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/neo4j/build-network-topology")
def build_network_topology(request: BuildNetworkTopologyRequest):
    """
    Construye una capa analitica agregada de topologia empresarial.
    """
    extra_args = []
    if not request.include_external_summary:
        extra_args.append("--skip-external-summary")
    if not request.rebuild_zone_relationships:
        extra_args.append("--no-rebuild-zone-relationships")

    cmd, result = run_python_script(
        "scripts/neo4j/build_network_topology.py",
        extra_args=extra_args,
    )
    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "build_network_topology",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    summary = read_json_if_exists(NETWORK_TOPOLOGY_SUMMARY)
    if summary is None:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "build_network_topology",
                "message": f"No se encontro el summary: {NETWORK_TOPOLOGY_SUMMARY}",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    return {
        "status": summary.get("status"),
        "step": "build_network_topology",
        "message": "Topología empresarial agregada construida correctamente.",
        "outputSummary": str(NETWORK_TOPOLOGY_SUMMARY),
        "observedIps": summary.get("observedIps"),
        "enterpriseAssets": summary.get("enterpriseAssets"),
        "protectedEnterpriseAssets": summary.get("protectedEnterpriseAssets"),
        "knownScenarioAssets": summary.get("knownScenarioAssets"),
        "externalEndpoints": summary.get("externalEndpoints"),
        "externalObservedEndpoints": summary.get("externalObservedEndpoints"),
        "enterpriseServices": summary.get("enterpriseServices"),
        "observedServiceEndpoints": summary.get("observedServiceEndpoints"),
        "enterpriseServiceEndpointsObserved": summary.get("enterpriseServiceEndpointsObserved"),
        "candidateEnterpriseServices": summary.get("candidateEnterpriseServices"),
        "scannedPortEndpoints": summary.get("scannedPortEndpoints"),
        "externalServices": summary.get("externalServiceEndpoints"),
        "specialServiceEndpoints": summary.get("specialServiceEndpoints"),
        "unknownObservedEndpoints": summary.get("unknownObservedEndpoints"),
        "unknownServiceEndpoints": summary.get("unknownServiceEndpoints"),
        "networkZones": summary.get("networkZones"),
        "zoneCommunications": summary.get("zoneCommunications"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/analysis/export-graph-views")
def export_graph_views(request: ExportGraphViewsRequest):
    """
    Ejecuta scripts/legacy/analysis/export_graph_views.py.

    Este endpoint lo usara el Workflow 08 para generar artefactos JSON
    de explicabilidad grafica a partir de los scores GNN ya importados
    en Neo4j. No reentrena el modelo ni resetea Neo4j.
    """
    script_path = ROOT / "scripts" / "legacy" / "analysis" / "export_graph_views.py"
    if not script_path.exists():
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "export_graph_views",
                "message": f"No existe el script: {script_path}",
            },
        )

    extra_args = [
        "--top-n",
        str(request.top_n),
        "--suspicious-ip-limit",
        str(request.suspicious_ip_limit),
        "--affected-services-limit",
        str(request.affected_services_limit),
    ]
    if request.write_neo4j_cases:
        extra_args.append("--write-neo4j-cases")
    if request.write_visual_graphs:
        extra_args.append("--write-visual-graphs")
    else:
        extra_args.append("--skip-visual-graphs")
    if request.include_internal_communication_maps:
        extra_args.append("--include-internal-communication-maps")
    else:
        extra_args.append("--skip-internal-communication-maps")
    extra_args.extend(
        [
            "--internal-map-max-edges",
            str(request.internal_map_max_edges),
            "--internal-map-top-services-per-device",
            str(request.internal_map_top_services_per_device),
            "--internal-map-min-total-bytes",
            str(request.internal_map_min_total_bytes),
        ]
    )
    if request.include_scenario_communication_maps:
        extra_args.append("--include-scenario-communication-maps")
    else:
        extra_args.append("--skip-scenario-communication-maps")
    extra_args.extend(["--scenario-map-max-edges", str(request.scenario_map_max_edges)])
    if request.scenario_map_include_zero_byte_scans:
        extra_args.append("--scenario-map-include-zero-byte-scans")
    else:
        extra_args.append("--skip-scenario-map-zero-byte-scans")
    if request.scenario_map_include_attacker:
        extra_args.append("--scenario-map-include-attacker")
    else:
        extra_args.append("--skip-scenario-map-attacker")

    cmd, result = run_python_script(
        "scripts/legacy/analysis/export_graph_views.py",
        extra_args=extra_args,
    )

    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "export_graph_views",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    summary = read_json_if_exists(GRAPH_VIEWS_SUMMARY)
    if summary is None:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "export_graph_views",
                "message": f"No se encontro el summary: {GRAPH_VIEWS_SUMMARY}",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    return {
        "status": summary.get("status"),
        "step": "export_graph_views",
        "message": "Workflow 08 completado correctamente. Vistas gráficas de anomalías generadas.",
        "outputDir": summary.get("outputDir"),
        "summaryJson": str(GRAPH_VIEWS_SUMMARY),
        "generatedFiles": summary.get("outputFiles", {}),
        "totalObservedRelationships": summary.get("totalObservedRelationships"),
        "scoredRelationships": summary.get("scoredRelationships"),
        "anomalyRelationships": summary.get("anomalyRelationships"),
        "activeModelType": summary.get("activeModelType"),
        "activeModelTypes": summary.get("activeModelTypes"),
        "baselineScoredRelationships": summary.get("baselineScoredRelationships"),
        "pygScoredRelationships": summary.get("pygScoredRelationships"),
        "pygV1ScoredRelationships": summary.get("pygV1ScoredRelationships"),
        "pygV2ScoredRelationships": summary.get("pygV2ScoredRelationships"),
        "anomalyCases": summary.get("anomalyCases"),
        "topAnomalySubgraphs": summary.get("topAnomalySubgraphs"),
        "suspiciousIpProfiles": summary.get("suspiciousIpProfiles"),
        "affectedServices": summary.get("affectedServices"),
        "neo4jCases": summary.get("neo4jCases"),
        "visualGraphsGenerated": summary.get("visualGraphsGenerated"),
        "visualGraphs": summary.get("visualGraphs"),
        "visualGraphsValidation": summary.get("visualGraphsValidation"),
        "visualQueriesCypher": summary.get("visualQueriesCypher"),
        "internalCommunicationMapsGenerated": summary.get("internalCommunicationMapsGenerated"),
        "internalCommunicationMapsSummary": summary.get("internalCommunicationMapsSummary"),
        "internalCommunicationMaps": summary.get("internalCommunicationMaps"),
        "internalEmployeeDeviceCount": summary.get("internalEmployeeDeviceCount"),
        "internalAttackerDeviceCount": summary.get("internalAttackerDeviceCount"),
        "noExternalDevicesInInternalMaps": summary.get("noExternalDevicesInInternalMaps"),
        "noExternalServicesInInternalMaps": summary.get("noExternalServicesInInternalMaps"),
        "onlyDeviceToServiceRelationships": summary.get("onlyDeviceToServiceRelationships"),
        "scenarioCommunicationMapsGenerated": summary.get("scenarioCommunicationMapsGenerated"),
        "scenarioCommunicationMapsSummary": summary.get("scenarioCommunicationMapsSummary"),
        "scenarioCommunicationMaps": summary.get("scenarioCommunicationMaps"),
        "knownScenarioIpsCount": summary.get("knownScenarioIpsCount"),
        "attackerIp": summary.get("attackerIp"),
        "attackerIncludedInScenarioMaps": summary.get("attackerIncludedInScenarioMaps"),
        "scenarioMapsOnlyKnownScenarioIps": summary.get("scenarioMapsOnlyKnownScenarioIps"),
        "scenarioMapsNoMassExternalIps": summary.get("scenarioMapsNoMassExternalIps"),
        "scenarioMapsDeviceToServiceOnly": summary.get("scenarioMapsDeviceToServiceOnly"),
        "scenarioAttackerTopRelationships": summary.get("scenarioAttackerTopRelationships"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/reports/generate-analysis-report")
def generate_analysis_report(request: GenerateAnalysisReportRequest):
    """
    Ejecuta scripts/reporting/generate_analysis_report.py.

    Este endpoint lo usara el Workflow 09 para generar un informe
    automatico y reutilizable a partir del grafo cargado en Neo4j.
    No reentrena el modelo, no preprocesa CSVs y no resetea Neo4j.
    """
    script_path = ROOT / "scripts" / "reporting" / "generate_analysis_report.py"
    if not script_path.exists():
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "generate_analysis_report",
                "message": f"No existe el script: {script_path}",
            },
        )

    extra_args = ["--top-n", str(request.top_n)]
    if not request.include_html:
        extra_args.append("--skip-html")
    if not request.include_markdown:
        extra_args.append("--skip-markdown")
    if not request.include_tables:
        extra_args.append("--skip-tables")
    if not request.include_visual_graphs:
        extra_args.append("--skip-visual-graphs")
    if request.include_internal_communication_maps:
        extra_args.append("--include-internal-communication-maps")
    else:
        extra_args.append("--skip-internal-communication-maps")
    if request.include_scenario_communication_maps:
        extra_args.append("--include-scenario-communication-maps")
    else:
        extra_args.append("--skip-scenario-communication-maps")

    cmd, result = run_python_script(
        "scripts/reporting/generate_analysis_report.py",
        extra_args=extra_args,
    )

    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "generate_analysis_report",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    summary = read_json_if_exists(ANALYSIS_REPORT_SUMMARY)
    if summary is None:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "generate_analysis_report",
                "message": f"No se encontro el summary: {ANALYSIS_REPORT_SUMMARY}",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )

    return {
        "status": summary.get("status"),
        "step": "generate_analysis_report",
        "message": "Workflow 09 completado correctamente. Informe automático de análisis generado.",
        "outputDir": summary.get("outputDir"),
        "reportMarkdown": summary.get("reportMarkdown"),
        "reportHtml": summary.get("reportHtml"),
        "informeHtml": summary.get("informeHtml"),
        "informeHtmlGenerated": summary.get("informeHtmlGenerated"),
        "informeInteractiveViewer": summary.get("informeInteractiveViewer"),
        "informeNeo4jLiveQueryPanel": summary.get("informeNeo4jLiveQueryPanel"),
        "timelineUsesAnomalyFlows": summary.get("timelineUsesAnomalyFlows"),
        "datasetAuthorLabelsHiddenInInforme": summary.get("datasetAuthorLabelsHiddenInInforme"),
        "reportInteractiveHtml": summary.get("reportInteractiveHtml"),
        "summaryJson": str(ANALYSIS_REPORT_SUMMARY),
        "dataJson": summary.get("dataJson"),
        "tablesGenerated": summary.get("tablesGenerated"),
        "figuresGenerated": summary.get("figuresGenerated"),
        "generalFiguresGenerated": summary.get("generalFiguresGenerated"),
        "visualGraphFiguresGenerated": summary.get("visualGraphFiguresGenerated"),
        "internalCommunicationMapFiguresGenerated": summary.get("internalCommunicationMapFiguresGenerated"),
        "scenarioCommunicationMapFiguresGenerated": summary.get("scenarioCommunicationMapFiguresGenerated"),
        "htmlEmbedsFigures": summary.get("htmlEmbedsFigures"),
        "markdownLinksFigures": summary.get("markdownLinksFigures"),
        "figurePaths": summary.get("figurePaths"),
        "visualGraphFigurePaths": summary.get("visualGraphFigurePaths"),
        "internalCommunicationMapFigurePaths": summary.get("internalCommunicationMapFigurePaths"),
        "scenarioCommunicationMapFigurePaths": summary.get("scenarioCommunicationMapFigurePaths"),
        "interactiveGraphsGenerated": summary.get("interactiveGraphsGenerated"),
        "internalCommunicationInteractiveGraphsGenerated": summary.get("internalCommunicationInteractiveGraphsGenerated"),
        "scenarioCommunicationInteractiveGraphsGenerated": summary.get("scenarioCommunicationInteractiveGraphsGenerated"),
        "interactiveGraphPaths": summary.get("interactiveGraphPaths"),
        "interactiveReportGenerated": summary.get("interactiveReportGenerated"),
        "internalCommunicationMapsGenerated": summary.get("internalCommunicationMapsGenerated"),
        "internalEmployeeDeviceCount": summary.get("internalEmployeeDeviceCount"),
        "internalAttackerDeviceCount": summary.get("internalAttackerDeviceCount"),
        "noExternalDevicesInInternalMaps": summary.get("noExternalDevicesInInternalMaps"),
        "noExternalServicesInInternalMaps": summary.get("noExternalServicesInInternalMaps"),
        "onlyDeviceToServiceRelationships": summary.get("onlyDeviceToServiceRelationships"),
        "scenarioCommunicationMapsGenerated": summary.get("scenarioCommunicationMapsGenerated"),
        "knownScenarioIpsCount": summary.get("knownScenarioIpsCount"),
        "attackerIp": summary.get("attackerIp"),
        "attackerIncludedInScenarioMaps": summary.get("attackerIncludedInScenarioMaps"),
        "scenarioMapsOnlyKnownScenarioIps": summary.get("scenarioMapsOnlyKnownScenarioIps"),
        "scenarioMapsNoMassExternalIps": summary.get("scenarioMapsNoMassExternalIps"),
        "scenarioMapsDeviceToServiceOnly": summary.get("scenarioMapsDeviceToServiceOnly"),
        "bestScenarioAttackMap": summary.get("bestScenarioAttackMap"),
        "scenarioAttackerTopRelationships": summary.get("scenarioAttackerTopRelationships"),
        "confirmedCommunicationEdges": summary.get("confirmedCommunicationEdges"),
        "confirmedCommunicationSourceIps": summary.get("confirmedCommunicationSourceIps"),
        "confirmedCommunicationGraphs": summary.get("confirmedCommunicationGraphs"),
        "confirmedCommunicationAnomalyEdges": summary.get("confirmedCommunicationAnomalyEdges"),
        "confirmedCommunicationSubnetGroups": summary.get("confirmedCommunicationSubnetGroups"),
        "observedIps": summary.get("observedIps"),
        "enterpriseAssets": summary.get("enterpriseAssets"),
        "protectedEnterpriseAssets": summary.get("protectedEnterpriseAssets"),
        "knownScenarioAssets": summary.get("knownScenarioAssets"),
        "externalEndpoints": summary.get("externalEndpoints"),
        "externalObservedEndpoints": summary.get("externalObservedEndpoints"),
        "specialEndpoints": summary.get("specialEndpoints"),
        "unknownObservedEndpoints": summary.get("unknownObservedEndpoints"),
        "privateObserved": summary.get("privateObserved"),
        "unknownObserved": summary.get("unknownObserved"),
        "observedServiceEndpoints": summary.get("observedServiceEndpoints"),
        "enterpriseServices": summary.get("enterpriseServices"),
        "enterpriseServiceEndpointsObserved": summary.get("enterpriseServiceEndpointsObserved"),
        "candidateEnterpriseServices": summary.get("candidateEnterpriseServices"),
        "scannedPortEndpoints": summary.get("scannedPortEndpoints"),
        "externalServiceEndpoints": summary.get("externalServiceEndpoints"),
        "externalServices": summary.get("externalServices"),
        "specialServiceEndpoints": summary.get("specialServiceEndpoints"),
        "specialServices": summary.get("specialServices"),
        "unknownServiceEndpoints": summary.get("unknownServiceEndpoints"),
        "unknownServices": summary.get("unknownServices"),
        "activeModelType": summary.get("activeModelType"),
        "baselineScoredRelationships": summary.get("baselineScoredRelationships"),
        "pygScoredRelationships": summary.get("pygScoredRelationships"),
        "pygV1ScoredRelationships": summary.get("pygV1ScoredRelationships"),
        "pygV2ScoredRelationships": summary.get("pygV2ScoredRelationships"),
        "baselineMetrics": summary.get("baselineMetrics"),
        "pygGnnMetrics": summary.get("pygGnnMetrics"),
        "pygGnnV1Metrics": summary.get("pygGnnV1Metrics"),
        "pygGnnV2Metrics": summary.get("pygGnnV2Metrics"),
        "bestModelByF1": summary.get("bestModelByF1"),
        "bestModelByRecall": summary.get("bestModelByRecall"),
        "bestModelByPrecision": summary.get("bestModelByPrecision"),
        "modelComparisonAvailable": summary.get("modelComparisonAvailable"),
        "usesPytorchGeometric": summary.get("usesPytorchGeometric"),
        "usesMessagePassing": summary.get("usesMessagePassing"),
        "usesEdgeAttrInMessagePassing": summary.get("usesEdgeAttrInMessagePassing"),
        "scoredRelationships": summary.get("scoredRelationships"),
        "anomalyRelationships": summary.get("anomalyRelationships"),
        "anomalyWindows": summary.get("anomalyWindows"),
        "suspiciousIps": summary.get("suspiciousIps"),
        "affectedServices": summary.get("affectedServices"),
        "visualGraphs": summary.get("visualGraphs"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }
# ============================================================
# ENDPOINT WORKFLOW 03 - PREPARAR DATASET GNN
# ============================================================

import subprocess as _subprocess
import sys as _sys
import json as _json
from pathlib import Path as _Path
from fastapi.responses import JSONResponse as _JSONResponse

_GNN_ROOT = _Path(__file__).resolve().parents[2]
_GNN_LEGACY_DIR = _GNN_ROOT / "scripts" / "legacy" / "gnn"
_GNN_DATASET_SCRIPT = _GNN_LEGACY_DIR / "prepare_gnn_dataset_from_neo4j.py"
_GNN_DATASET_SUMMARY = _GNN_ROOT / "data" / "gnn" / "fox_graph" / "gnn_dataset_summary.json"
_GNN_PYG_DATASET_SCRIPT = _GNN_LEGACY_DIR / "prepare_pyg_dataset_from_csv.py"
_GNN_PYG_DATASET_SUMMARY = _GNN_ROOT / "data" / "gnn" / "fox_graph" / "pyg" / "pyg_dataset_summary.json"
_GNN_PYG_V2_DATASET_SCRIPT = _GNN_LEGACY_DIR / "prepare_pyg_v2_dataset_from_csv.py"
_GNN_PYG_V2_DATASET_SUMMARY = _GNN_ROOT / "data" / "gnn" / "fox_graph" / "pyg_v2" / "pyg_dataset_v2_summary.json"
_GNN_TRAIN_SCRIPT = _GNN_LEGACY_DIR / "train_gnn_model.py"
_GNN_TRAINING_SUMMARY = _GNN_ROOT / "models" / "baselines" / "edge_autoencoder_baseline_v1" / "training_summary.json"
_GNN_PYG_TRAIN_SCRIPT = _GNN_LEGACY_DIR / "train_pyg_gnn_model.py"
_GNN_PYG_TRAINING_SUMMARY = _GNN_ROOT / "models" / "fox_pyg_gnn_v1" / "training_summary.json"
_GNN_PYG_V2_TRAIN_SCRIPT = _GNN_LEGACY_DIR / "train_pyg_gnn_v2_model.py"
_GNN_PYG_V2_TRAINING_SUMMARY = _GNN_ROOT / "models" / "fox_pyg_gnn_v2" / "training_summary.json"
_GNN_INFERENCE_SCRIPT = _GNN_LEGACY_DIR / "run_gnn_inference.py"
_GNN_INFERENCE_SUMMARY = _GNN_ROOT / "data" / "gnn" / "fox_graph" / "gnn_inference_summary.json"
_GNN_PYG_INFERENCE_SCRIPT = _GNN_LEGACY_DIR / "run_pyg_gnn_inference.py"
_GNN_PYG_INFERENCE_SUMMARY = _GNN_ROOT / "data" / "gnn" / "fox_graph" / "pyg_gnn_v1_inference_summary.json"
_GNN_PYG_V2_INFERENCE_SCRIPT = _GNN_LEGACY_DIR / "run_pyg_gnn_v2_inference.py"
_GNN_PYG_V2_INFERENCE_SUMMARY = _GNN_ROOT / "data" / "gnn" / "fox_graph" / "pyg_gnn_v2_inference_summary.json"

SUPPORTED_GNN_MODEL_TYPES = {"edge_autoencoder_baseline", "pyg_gnn_v1", "pyg_gnn_v2"}


@app.post("/gnn/prepare-dataset")
def prepare_gnn_dataset(request: PrepareGnnDatasetRequest | None = None):
    """
    Endpoint usado por el Workflow 03.

    Exporta desde Neo4j:
    - gnn_nodes.csv
    - gnn_train_edges.csv
    - gnn_inference_edges.csv
    - gnn_dataset_summary.json
    """

    request = request or PrepareGnnDatasetRequest()

    if not _GNN_DATASET_SCRIPT.exists():
        return _JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "prepare_gnn_dataset",
                "message": f"No existe el script: {_GNN_DATASET_SCRIPT}"
            }
        )

    result = _subprocess.run(
        [_sys.executable, str(_GNN_DATASET_SCRIPT)],
        cwd=str(_GNN_ROOT),
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        return _JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "prepare_gnn_dataset",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:]
            }
        )

    if not _GNN_DATASET_SUMMARY.exists():
        return _JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "prepare_gnn_dataset",
                "message": f"No se encontró el summary: {_GNN_DATASET_SUMMARY}",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:]
            }
        )

    with open(_GNN_DATASET_SUMMARY, "r", encoding="utf-8") as f:
        summary = _json.load(f)

    pyg_summary = None
    pyg_stdout_tail = None
    pyg_v2_summary = None
    pyg_v2_stdout_tail = None
    if request.include_pyg:
        if not _GNN_PYG_DATASET_SCRIPT.exists():
            return _JSONResponse(
                status_code=500,
                content={
                    "status": "error",
                    "step": "prepare_pyg_dataset",
                    "message": f"No existe el script: {_GNN_PYG_DATASET_SCRIPT}",
                },
            )

        pyg_result = _subprocess.run(
            [_sys.executable, str(_GNN_PYG_DATASET_SCRIPT)],
            cwd=str(_GNN_ROOT),
            capture_output=True,
            text=True,
        )
        pyg_stdout_tail = pyg_result.stdout[-3000:]

        if pyg_result.returncode != 0:
            return _JSONResponse(
                status_code=500,
                content={
                    "status": "error",
                    "step": "prepare_pyg_dataset",
                    "stdout_tail": pyg_result.stdout[-4000:],
                    "stderr_tail": pyg_result.stderr[-4000:],
                },
            )

        if not _GNN_PYG_DATASET_SUMMARY.exists():
            return _JSONResponse(
                status_code=500,
                content={
                    "status": "error",
                    "step": "prepare_pyg_dataset",
                    "message": f"No se encontró el summary PyG: {_GNN_PYG_DATASET_SUMMARY}",
                    "stdout_tail": pyg_result.stdout[-4000:],
                    "stderr_tail": pyg_result.stderr[-4000:],
                },
            )

        with open(_GNN_PYG_DATASET_SUMMARY, "r", encoding="utf-8") as f:
            pyg_summary = _json.load(f)

    if request.include_pyg_v2:
        if not _GNN_PYG_V2_DATASET_SCRIPT.exists():
            return _JSONResponse(
                status_code=500,
                content={
                    "status": "error",
                    "step": "prepare_pyg_v2_dataset",
                    "message": f"No existe el script: {_GNN_PYG_V2_DATASET_SCRIPT}",
                },
            )

        pyg_v2_result = _subprocess.run(
            [_sys.executable, str(_GNN_PYG_V2_DATASET_SCRIPT)],
            cwd=str(_GNN_ROOT),
            capture_output=True,
            text=True,
        )
        pyg_v2_stdout_tail = pyg_v2_result.stdout[-3000:]

        if pyg_v2_result.returncode != 0:
            return _JSONResponse(
                status_code=500,
                content={
                    "status": "error",
                    "step": "prepare_pyg_v2_dataset",
                    "stdout_tail": pyg_v2_result.stdout[-4000:],
                    "stderr_tail": pyg_v2_result.stderr[-4000:],
                },
            )

        if not _GNN_PYG_V2_DATASET_SUMMARY.exists():
            return _JSONResponse(
                status_code=500,
                content={
                    "status": "error",
                    "step": "prepare_pyg_v2_dataset",
                    "message": f"No se encontró el summary PyG v2: {_GNN_PYG_V2_DATASET_SUMMARY}",
                    "stdout_tail": pyg_v2_result.stdout[-4000:],
                    "stderr_tail": pyg_v2_result.stderr[-4000:],
                },
            )

        with open(_GNN_PYG_V2_DATASET_SUMMARY, "r", encoding="utf-8") as f:
            pyg_v2_summary = _json.load(f)

    return {
        "status": "ok",
        "step": "prepare_gnn_dataset",
        "summary": summary,
        "baselineCsvDataset": summary,
        "pygDataset": pyg_summary,
        "pygV2Dataset": pyg_v2_summary,
        "pygDataPath": pyg_summary.get("artifacts", {}).get("pyg_data", {}).get("path") if pyg_summary else None,
        "pygDatasetSummary": str(_GNN_PYG_DATASET_SUMMARY) if pyg_summary else None,
        "pygV2DataPath": pyg_v2_summary.get("artifacts", {}).get("pyg_data_v2", {}).get("path") if pyg_v2_summary else None,
        "pygV2DatasetSummary": str(_GNN_PYG_V2_DATASET_SUMMARY) if pyg_v2_summary else None,
        "usesTorchGeometricData": (pyg_v2_summary or pyg_summary or {}).get("usesTorchGeometricData", False),
        "usesPytorchGeometric": (pyg_v2_summary or pyg_summary or {}).get("usesPytorchGeometric", False),
        "hasEdgeIndex": (pyg_v2_summary or pyg_summary or {}).get("hasEdgeIndex", False),
        "hasX": (pyg_v2_summary or pyg_summary or {}).get("hasX", False),
        "hasEdgeAttr": (pyg_v2_summary or pyg_summary or {}).get("hasEdgeAttr", False),
        "usesCleanTrainMessageGraph": (pyg_v2_summary or {}).get("usesCleanTrainMessageGraph", False),
        "validation": (pyg_v2_summary or pyg_summary or {}).get("validation", "GNN DATASET OK"),
        "output_dir": summary.get("output_dir"),
        "files": summary.get("files", {}),
        "stdout_tail": result.stdout[-3000:],
        "pyg_stdout_tail": pyg_stdout_tail,
        "pyg_v2_stdout_tail": pyg_v2_stdout_tail,
    }


@app.post("/gnn/train-model")
def train_gnn_model(request: TrainGnnModelRequest | None = None):
    """
    Endpoint usado por el Workflow 04.

    Entrena el modelo solicitado.

    - model_type=edge_autoencoder_baseline: baseline neuronal de aristas.
    - model_type=pyg_gnn_v1: GNN PyTorch Geometric con Data/edge_index/message passing.
    - model_type=pyg_gnn_v2: GNN edge-aware con edge_attr en message passing.
    """

    request = request or TrainGnnModelRequest()
    if request.model_type not in SUPPORTED_GNN_MODEL_TYPES:
        return _JSONResponse(
            status_code=400,
            content={
                "status": "error",
                "step": "train_gnn_model",
                "message": f"model_type no soportado: {request.model_type}",
            },
        )

    train_scripts = {
        "edge_autoencoder_baseline": (_GNN_TRAIN_SCRIPT, _GNN_TRAINING_SUMMARY),
        "pyg_gnn_v1": (_GNN_PYG_TRAIN_SCRIPT, _GNN_PYG_TRAINING_SUMMARY),
        "pyg_gnn_v2": (_GNN_PYG_V2_TRAIN_SCRIPT, _GNN_PYG_V2_TRAINING_SUMMARY),
    }
    script, summary_path = train_scripts[request.model_type]

    if not script.exists():
        return _JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "train_gnn_model",
                "message": f"No existe el script: {script}"
            }
        )

    result = _subprocess.run(
        [_sys.executable, str(script)],
        cwd=str(_GNN_ROOT),
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        return _JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "train_gnn_model",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:]
            }
        )

    if not summary_path.exists():
        return _JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "train_gnn_model",
                "message": f"No se encontro el summary: {summary_path}",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:]
            }
        )

    with open(summary_path, "r", encoding="utf-8") as f:
        summary = _json.load(f)

    quality = summary.get("quality", {})
    metrics = summary.get("metrics", {})

    return {
        "status": "ok",
        "step": "train_gnn_model",
        "modelType": summary.get("modelType", request.model_type),
        "model_type": summary.get("model_type"),
        "rows_used": summary.get("rows_used"),
        "train_edges": summary.get("train_edges"),
        "val_edges": summary.get("val_edges"),
        "features_used": summary.get("features_used"),
        "nodeFeatures": summary.get("nodeFeatures"),
        "edgeFeatures": summary.get("edgeFeatures"),
        "architecture": summary.get("architecture"),
        "convType": summary.get("convType"),
        "messageEdges": summary.get("messageEdges"),
        "metrics": metrics,
        "threshold": summary.get("threshold"),
        "artifacts": summary.get("artifacts"),
        "labels_used_as_features": quality.get("labels_used_as_features"),
        "attacker_role_used_as_feature": quality.get("attacker_role_used_as_feature"),
        "scope_or_service_kind_used_as_feature": quality.get("scope_or_service_kind_used_as_feature"),
        "uses_inference_edges_for_training": quality.get("uses_inference_edges_for_training"),
        "forbidden_feature_columns_used": quality.get(
            "forbidden_feature_columns_used",
            summary.get("forbiddenFeatureColumnsUsed"),
        ),
        "usesPytorchGeometric": summary.get("usesPytorchGeometric", False),
        "usesMessagePassing": summary.get("usesMessagePassing", False),
        "usesEdgeIndex": summary.get("usesEdgeIndex", False),
        "usesEdgeAttrInMessagePassing": summary.get("usesEdgeAttrInMessagePassing", False),
        "usesCleanTrainMessageGraph": summary.get("usesCleanTrainMessageGraph", False),
        "thresholdPercentile": summary.get("thresholdPercentile"),
        "usesTorchGeometricData": summary.get("usesTorchGeometricData", False),
        "validation": summary.get("validation", "GNN TRAINING OK"),
        "stdout_tail": result.stdout[-3000:]
    }


@app.post("/gnn/run-inference")
def run_gnn_inference(request: RunGnnInferenceRequest | None = None):
    """
    Endpoint usado por el Workflow 05.

    Ejecuta inferencia sobre:
    - data/gnn/fox_graph/gnn_inference_edges.csv

    Usa el modelo y artefactos entrenados por el Workflow 04.
    """

    request = request or RunGnnInferenceRequest()
    if request.model_type not in SUPPORTED_GNN_MODEL_TYPES:
        return _JSONResponse(
            status_code=400,
            content={
                "status": "error",
                "step": "run_gnn_inference",
                "message": f"model_type no soportado: {request.model_type}",
            },
        )

    inference_scripts = {
        "edge_autoencoder_baseline": (_GNN_INFERENCE_SCRIPT, _GNN_INFERENCE_SUMMARY),
        "pyg_gnn_v1": (_GNN_PYG_INFERENCE_SCRIPT, _GNN_PYG_INFERENCE_SUMMARY),
        "pyg_gnn_v2": (_GNN_PYG_V2_INFERENCE_SCRIPT, _GNN_PYG_V2_INFERENCE_SUMMARY),
    }
    script, summary_path = inference_scripts[request.model_type]

    if not script.exists():
        return _JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "run_gnn_inference",
                "message": f"No existe el script: {script}"
            }
        )

    result = _subprocess.run(
        [_sys.executable, str(script)],
        cwd=str(_GNN_ROOT),
        capture_output=True,
        text=True
    )

    if result.returncode != 0:
        return _JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "run_gnn_inference",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:]
            }
        )

    if not summary_path.exists():
        return _JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "run_gnn_inference",
                "message": f"No se encontro el summary: {summary_path}",
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:]
            }
        )

    with open(summary_path, "r", encoding="utf-8") as f:
        summary = _json.load(f)

    quality = summary.get("quality", {})

    return {
        "status": "ok",
        "step": "run_gnn_inference",
        "modelType": summary.get("modelType", request.model_type),
        "model_type": summary.get("model_type"),
        "rowsScored": summary.get("rowsScored", summary.get("totalRows")),
        "anomalyRows": summary.get("anomalyRows"),
        "anomalyRate": summary.get("anomalyRate"),
        "threshold": summary.get("threshold"),
        "thresholdPercentile": summary.get("thresholdPercentile"),
        "thresholdSweepAvailable": summary.get("thresholdSweepAvailable"),
        "precision": summary.get("precision"),
        "recall": summary.get("recall"),
        "f1": summary.get("f1"),
        "prAuc": summary.get("prAuc"),
        "metrics": summary.get("metrics"),
        "topAnomalyLabels": summary.get("topAnomalyLabels"),
        "topAnomalyAttackPhases": summary.get("topAnomalyAttackPhases"),
        "artifacts": summary.get("artifacts"),
        "labels_used_as_features": quality.get("labels_used_as_features"),
        "attacker_role_used_as_feature": quality.get("attacker_role_used_as_feature"),
        "scope_or_service_kind_used_as_feature": quality.get("scope_or_service_kind_used_as_feature"),
        "forbidden_feature_columns_used": quality.get(
            "forbidden_feature_columns_used",
            summary.get("forbiddenFeatureColumnsUsed"),
        ),
        "usesPytorchGeometric": summary.get("usesPytorchGeometric", False),
        "usesMessagePassing": summary.get("usesMessagePassing", False),
        "usesEdgeIndex": summary.get("usesEdgeIndex", False),
        "usesEdgeAttrInMessagePassing": summary.get("usesEdgeAttrInMessagePassing", False),
        "usesCleanTrainMessageGraph": summary.get("usesCleanTrainMessageGraph", False),
        "usesTorchGeometricData": summary.get("usesTorchGeometricData", False),
        "validation": summary.get("validation", "GNN INFERENCE OK"),
        "stdout_tail": result.stdout[-3000:]
    }


@app.post("/neo4j/import-netflow-windows")
def import_netflow_windows(request: ImportNetflowWindowsRequest | None = None):
    """
    Pipeline v2: importa solo `netflow_fox.csv` al grafo base.
    `resetDatabase` es `false` por defecto.
    """
    request = request or ImportNetflowWindowsRequest()
    extra_args = [
        "--input-csv",
        request.input_csv,
        "--window-size-seconds",
        str(request.window_size_seconds),
    ]
    if request.resetDatabase:
        extra_args.append("--reset-database")
    cmd, result = run_python_script("scripts/neo4j/import_netflow_windows_to_neo4j.py", extra_args=extra_args)
    if result.returncode != 0:
        return JSONResponse(status_code=500, content={"status": "error", "step": "import_netflow_windows", "command": cmd, "stdout_tail": result.stdout[-4000:], "stderr_tail": result.stderr[-4000:]})
    summary = read_json_if_exists(NETFLOW_NEO4J_IMPORT_SUMMARY)
    if summary is None:
        return JSONResponse(status_code=500, content={"status": "error", "message": f"No se encontro {NETFLOW_NEO4J_IMPORT_SUMMARY}"})
    return {
        "status": summary.get("status"),
        "step": "import_netflow_windows",
        "devices": summary.get("devices"),
        "services": summary.get("services"),
        "timeWindows": summary.get("timeWindows"),
        "observedInWindow": summary.get("observedInWindow"),
        "consumes": summary.get("consumes"),
        "offers": summary.get("offers"),
        "resetDatabase": summary.get("resetDatabase"),
        "noGroundTruthPropertiesInNeo4j": summary.get("noGroundTruthPropertiesInNeo4j"),
        "importedFrom": summary.get("importedFrom"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/gnn/train-score-evaluate")
def train_score_evaluate(request: TrainScoreEvaluateRequest | None = None):
    """
    Pipeline v2: entrena, puntua y evalua pyg_gnn_v2_netflow.
    """
    request = request or TrainScoreEvaluateRequest()
    extra_args = [
        "--model-type",
        request.model_type,
        "--train-start",
        request.train_start,
        "--train-end",
        request.train_end,
        "--validation-csv",
        request.validation_csv,
        "--threshold-method",
        request.threshold_method,
        "--threshold-percentile",
        str(request.threshold_percentile),
    ]
    if request.run_id:
        extra_args.extend(["--run-id", request.run_id])
    if request.fold_id:
        extra_args.extend(["--fold-id", request.fold_id])
    if request.test_start:
        extra_args.extend(["--test-start", request.test_start])
    if request.test_end:
        extra_args.extend(["--test-end", request.test_end])
    if request.output_subdir:
        extra_args.extend(["--output-subdir", request.output_subdir])
    if request.import_to_neo4j:
        extra_args.append("--import-to-neo4j")
    if request.update_active_model:
        extra_args.append("--update-active-model")
    for ip in request.exclude_ips_from_train:
        extra_args.extend(["--exclude-ip", ip])
    if request.safe_audit_only:
        extra_args.append("--safe-audit-only")
    cmd, result = run_python_script("scripts/gnn/train_score_evaluate_netflow.py", extra_args=extra_args)
    if result.returncode != 0:
        return JSONResponse(status_code=500, content={"status": "error", "step": "train_score_evaluate", "command": cmd, "stdout_tail": result.stdout[-4000:], "stderr_tail": result.stderr[-4000:]})
    summary_path = NETFLOW_GNN_TRAINING_SUMMARY
    if request.output_subdir:
        summary_path = ROOT / "models" / "fox_gnn_v2_netflow" / request.output_subdir / "training_summary.json"
    summary = read_json_if_exists(summary_path)
    if summary is None:
        return JSONResponse(status_code=500, content={"status": "error", "message": f"No se encontro {summary_path}"})
    metrics = summary.get("metrics", {})
    return {
        "status": summary.get("status"),
        "step": "train_score_evaluate",
        "runId": summary.get("runId"),
        "foldId": summary.get("foldId"),
        "modelType": summary.get("modelType"),
        "executionMode": summary.get("executionMode"),
        "isExperimentalFold": summary.get("isExperimentalFold"),
        "usesPytorchGeometric": summary.get("usesPytorchGeometric"),
        "usesMessagePassing": summary.get("usesMessagePassing"),
        "usesEdgeIndex": summary.get("usesEdgeIndex"),
        "usesEdgeAttr": summary.get("usesEdgeAttr"),
        "usesEdgeAttrInMessagePassing": summary.get("usesEdgeAttrInMessagePassing"),
        "trainPeriodStart": summary.get("trainPeriodStart"),
        "trainPeriodEnd": summary.get("trainPeriodEnd"),
        "testPeriodStart": summary.get("testPeriodStart"),
        "testPeriodEnd": summary.get("testPeriodEnd"),
        "trainPeriodDays": summary.get("trainPeriodDays"),
        "excludedIpsFromTrain": summary.get("excludedIpsFromTrain"),
        "excludedIpsFromTest": summary.get("excludedIpsFromTest"),
        "noGroundTruthFeatures": summary.get("noGroundTruthFeatures"),
        "validationCsvUsedOnlyForEvaluation": summary.get("validationCsvUsedOnlyForEvaluation"),
        "groundTruthUsedForTrainingCleaningOnly": summary.get("groundTruthUsedForTrainingCleaningOnly"),
        "importToNeo4j": summary.get("importToNeo4j"),
        "updateActiveModel": summary.get("updateActiveModel"),
        "scoredRelationWindows": summary.get("scoredRelationWindows"),
        "relationWindowsScored": summary.get("scoredRelationWindows"),
        "scoredAllRelationWindows": summary.get("scoredAllRelationWindows"),
        "train_edges": summary.get("train_edges"),
        "train_windows": metrics.get("train_windows"),
        "test_edges": summary.get("test_edges"),
        "test_windows": metrics.get("test_windows"),
        "inference_edges": summary.get("inference_edges"),
        "anomalyRows": summary.get("anomalyRows"),
        "anomaliesDetected": summary.get("anomaliesDetected"),
        "anomalyRate": summary.get("anomalyRate"),
        "threshold": summary.get("threshold"),
        "thresholdPercentile": summary.get("thresholdPercentile"),
        "metrics": metrics,
        "periodMetrics": summary.get("periodMetrics"),
        "phaseRecallSummary": summary.get("phaseRecallSummary"),
        "errorAnalysis": summary.get("errorAnalysis"),
        "foldComparison": summary.get("foldComparison"),
        "foldReport": summary.get("foldReport"),
        "precision": summary.get("precision"),
        "recall": summary.get("recall"),
        "f1_score": summary.get("f1_score"),
        "f1": summary.get("f1"),
        "pr_auc": summary.get("pr_auc"),
        "roc_auc": summary.get("roc_auc"),
        "confusionMatrix": summary.get("confusionMatrix"),
        "leakageAudit": summary.get("leakageAudit"),
        "artifacts": summary.get("artifacts"),
        "warning": summary.get("warning"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.get("/gnn/neo4j-pyg-status")
def neo4j_pyg_status():
    """
    Estado read-only de la prueba operativa Neo4j -> PyG.
    No ejecuta entrenamiento, inferencia ni escritura en Neo4j.
    """
    extraction = read_json_if_exists(NEO4J_TO_PYG_EXTRACTION_SUMMARY)
    parity = read_json_if_exists(NEO4J_TO_PYG_PARITY_REPORT)
    training = read_json_if_exists(NEO4J_TO_PYG_TRAINING_SUMMARY)
    metrics = training.get("metrics", {}) if training else {}
    artifacts = training.get("artifacts", {}) if training else {}
    return {
        "status": "ok",
        "step": "neo4j_pyg_status",
        "scripts": {
            "extractNeo4jGraphForPyg": file_info(ROOT / "scripts" / "gnn" / "extract_neo4j_graph_for_pyg.py"),
            "validateNeo4jPygParity": file_info(ROOT / "scripts" / "gnn" / "validate_neo4j_pyg_parity.py"),
            "trainScoreEvaluateFromNeo4j": file_info(ROOT / "scripts" / "gnn" / "train_score_evaluate_from_neo4j.py"),
        },
        "extraction": {
            "exists": extraction is not None,
            "validation": extraction.get("validation") if extraction else None,
            "fullRelationWindows": extraction.get("fullRelationWindows") if extraction else None,
            "trainRelationWindows": extraction.get("trainRelationWindows") if extraction else None,
            "testRelationWindows": extraction.get("testRelationWindows") if extraction else None,
            "forbiddenFeatureColumnsDetected": extraction.get("forbiddenFeatureColumnsDetected") if extraction else None,
        },
        "parity": {
            "exists": parity is not None,
            "validation": parity.get("validation") if parity else None,
            "parityStatus": parity.get("parityStatus") if parity else None,
            "reportJson": rel_path(NEO4J_TO_PYG_PARITY_REPORT),
        },
        "latestModel": {
            "exists": (NEO4J_TO_PYG_MODEL_DIR / "model.pt").exists(),
            "modelDir": rel_path(NEO4J_TO_PYG_MODEL_DIR),
            "modelPath": rel_path(NEO4J_TO_PYG_MODEL_DIR / "model.pt"),
            "modelType": training.get("modelType") if training else None,
            "runId": training.get("runId") if training else None,
            "validation": training.get("validation") if training else None,
        },
        "latestMetrics": {
            "threshold": training.get("threshold") if training else None,
            "precision": training.get("precision") if training else None,
            "recall": training.get("recall") if training else None,
            "f1_score": training.get("f1_score") if training else None,
            "pr_auc": training.get("pr_auc") if training else None,
            "roc_auc": training.get("roc_auc") if training else None,
            "confusionMatrix": training.get("confusionMatrix") if training else None,
            "train_edges": training.get("train_edges") if training else None,
            "train_windows": metrics.get("train_windows"),
            "test_edges": training.get("test_edges") if training else None,
            "test_windows": metrics.get("test_windows"),
        },
        "paths": {
            "dataDir": rel_path(NEO4J_TO_PYG_DIR),
            "modelDir": rel_path(NEO4J_TO_PYG_MODEL_DIR),
            "reportsDir": rel_path(NEO4J_TO_PYG_REPORT_DIR),
            "scoresPath": artifacts.get("gnn_scores"),
            "comparisonReportPath": rel_path(NEO4J_TO_PYG_COMPARISON_REPORT),
            "nvlReportPath": rel_path(NEO4J_NVL_REPORT),
        },
        "neo4jWritePerformed": False,
        "activeModelTypeUpdated": False,
    }


@app.post("/gnn/train-from-neo4j")
def train_from_neo4j(request: TrainFromNeo4jRequest | None = None):
    """
    Entrena/evalua PyG leyendo el grafo temporal desde Neo4j.
    Por defecto se ejecuta en dry-run para evitar entrenamiento pesado accidental.
    Nunca importa scores a Neo4j desde este endpoint.
    """
    request = request or TrainFromNeo4jRequest()
    if request.import_scores_to_neo4j:
        return JSONResponse(
            status_code=400,
            content={
                "status": "error",
                "step": "train_from_neo4j",
                "message": "import_scores_to_neo4j debe permanecer false; la importacion se hace en un workflow separado.",
            },
        )
    extra_args = [
        "--scenario",
        request.scenario,
        "--fold",
        request.fold,
        "--train-start",
        request.train_start,
        "--train-end",
        request.train_end,
        "--test-start",
        request.test_start,
        "--test-end",
        request.test_end,
        "--epochs",
        str(request.epochs),
        "--patience",
        str(request.patience),
    ]
    if request.run_id:
        extra_args.extend(["--run-id", request.run_id])
    for ip in request.exclude_ip:
        extra_args.extend(["--exclude-ip", ip])

    extract_args = ["--scenario", request.scenario, "--output-dir", rel_path(NEO4J_TO_PYG_DIR)]
    if request.dry_run:
        status = neo4j_pyg_status()
        return {
            "status": "ok",
            "step": "train_from_neo4j",
            "dryRun": True,
            "message": "Dry-run: no se ha lanzado entrenamiento ni escritura en Neo4j.",
            "plannedExtractionCommand": command_preview("scripts/gnn/extract_neo4j_graph_for_pyg.py", extract_args),
            "plannedTrainingCommand": command_preview("scripts/gnn/train_score_evaluate_from_neo4j.py", extra_args),
            "existingStatus": status,
            "importScoresToNeo4j": False,
            "validation": "NEO4J TRAIN FROM PYG DRY RUN OK",
        }

    cmd_extract, result_extract = run_python_script("scripts/gnn/extract_neo4j_graph_for_pyg.py", extra_args=extract_args)
    if result_extract.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "train_from_neo4j_extract",
                "command": cmd_extract,
                "stdout_tail": result_extract.stdout[-4000:],
                "stderr_tail": result_extract.stderr[-4000:],
            },
        )
    cmd, result = run_python_script("scripts/gnn/train_score_evaluate_from_neo4j.py", extra_args=extra_args)
    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "train_from_neo4j",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )
    summary = read_json_if_exists(NEO4J_TO_PYG_TRAINING_SUMMARY)
    if summary is None:
        return JSONResponse(status_code=500, content={"status": "error", "message": f"No se encontro {NEO4J_TO_PYG_TRAINING_SUMMARY}"})
    metrics = summary.get("metrics", {})
    artifacts = summary.get("artifacts", {})
    return {
        "status": summary.get("status"),
        "step": "train_from_neo4j",
        "dryRun": False,
        "runId": summary.get("runId"),
        "modelType": summary.get("modelType"),
        "metrics": metrics,
        "threshold": summary.get("threshold"),
        "precision": summary.get("precision"),
        "recall": summary.get("recall"),
        "f1_score": summary.get("f1_score"),
        "pr_auc": summary.get("pr_auc"),
        "roc_auc": summary.get("roc_auc"),
        "model_dir": artifacts.get("model_dir") or rel_path(NEO4J_TO_PYG_MODEL_DIR),
        "scores_path": artifacts.get("gnn_scores"),
        "reports_dir": rel_path(NEO4J_TO_PYG_REPORT_DIR),
        "comparison_report_path": rel_path(NEO4J_TO_PYG_COMPARISON_REPORT),
        "importScoresToNeo4j": False,
        "neo4jWritePerformed": False,
        "activeModelTypeUpdated": False,
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/gnn/infer-from-neo4j")
def infer_from_neo4j(request: InferFromNeo4jRequest | None = None):
    """
    Endpoint operativo preparado para inferencia Neo4j -> PyG.
    En esta fase valida modelo y extracción en modo seguro. La escritura
    a Neo4j queda desactivada por defecto.
    """
    request = request or InferFromNeo4jRequest()
    model_dir = Path(request.model_dir)
    if not model_dir.is_absolute():
        model_dir = ROOT / model_dir
    model_path = model_dir / "model.pt"
    if request.write_to_neo4j and request.dry_run:
        return JSONResponse(
            status_code=400,
            content={"status": "error", "step": "infer_from_neo4j", "message": "write_to_neo4j no puede ser true en dry_run."},
        )
    if request.write_to_neo4j:
        return JSONResponse(
            status_code=400,
            content={
                "status": "error",
                "step": "infer_from_neo4j",
                "message": "La escritura de inferencia a Neo4j aun no esta habilitada; use write_to_neo4j=false.",
            },
        )
    if not model_path.exists():
        return JSONResponse(
            status_code=404,
            content={"status": "error", "step": "infer_from_neo4j", "message": f"No existe el modelo {model_path}"},
        )

    extract_args = ["--scenario", request.scenario, "--output-dir", rel_path(NEO4J_TO_PYG_DIR), "--dry-run"]
    if request.start:
        extract_args.extend(["--start", request.start])
    if request.end:
        extract_args.extend(["--end", request.end])
    cmd, result = run_python_script("scripts/gnn/extract_neo4j_graph_for_pyg.py", extra_args=extract_args)
    if result.returncode != 0:
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "step": "infer_from_neo4j_extract_check",
                "command": cmd,
                "stdout_tail": result.stdout[-4000:],
                "stderr_tail": result.stderr[-4000:],
            },
        )
    return {
        "status": "ok",
        "step": "infer_from_neo4j",
        "dryRun": request.dry_run,
        "message": "Inferencia operativa preparada en modo seguro; no se escribieron scores en Neo4j.",
        "scenario": request.scenario,
        "runId": request.run_id,
        "modelDir": rel_path(model_dir),
        "modelExists": True,
        "threshold": request.threshold,
        "start": request.start,
        "end": request.end,
        "writeToNeo4j": False,
        "scoreProperty": request.score_property,
        "flagProperty": request.flag_property,
        "plannedWriteProperties": [request.score_property, request.flag_property, "neo4jModelRunId"],
        "extractionCheck": "ok",
        "stdout_tail": result.stdout[-3000:],
        "validation": "NEO4J INFER FROM PYG DRY RUN OK",
    }


@app.post("/neo4j/import-netflow-gnn-scores")
def import_netflow_gnn_scores(request: ImportNetflowGnnScoresRequest | None = None):
    """
    Pipeline v2: importa scores GNN ya calculados usando MATCH sobre
    relaciones existentes.
    """
    request = request or ImportNetflowGnnScoresRequest()
    extra_args = ["--scores-csv", request.scores_csv, "--metrics-json", request.metrics_json, "--model-type", request.model_type]
    cmd, result = run_python_script("scripts/neo4j/import_netflow_gnn_scores.py", extra_args=extra_args)
    if result.returncode != 0:
        return JSONResponse(status_code=500, content={"status": "error", "step": "import_netflow_gnn_scores", "command": cmd, "stdout_tail": result.stdout[-4000:], "stderr_tail": result.stderr[-4000:]})
    summary = read_json_if_exists(NETFLOW_GNN_SCORES_IMPORT_SUMMARY)
    if summary is None:
        return JSONResponse(status_code=500, content={"status": "error", "message": f"No se encontro {NETFLOW_GNN_SCORES_IMPORT_SUMMARY}"})
    return {
        "status": summary.get("status"),
        "step": "import_netflow_gnn_scores",
        "activeModelType": summary.get("activeModelType"),
        "relationshipsMatched": summary.get("relationshipsMatched"),
        "relationshipsUpdated": summary.get("relationshipsUpdated"),
        "missingRelationships": summary.get("missingRelationships"),
        "deviceScoresUpdated": summary.get("deviceScoresUpdated"),
        "serviceScoresUpdated": summary.get("serviceScoresUpdated"),
        "timeWindowScoresUpdated": summary.get("timeWindowScoresUpdated"),
        "modelRunCreated": summary.get("modelRunCreated"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/alerts/gnn-discord-summary")
def alerts_gnn_discord_summary(request: AlertGnnDiscordSummaryRequest | None = None):
    """
    Pipeline v2: construye resumen de Discord sin exponer webhooks ni tokens.
    """
    request = request or AlertGnnDiscordSummaryRequest()
    extra_args = ["--mode", request.mode, "--limit", str(request.limit)]
    if request.notifyAndMark:
        extra_args.append("--notify-and-mark")
    cmd, result = run_python_script("scripts/alerts/gnn_discord_summary.py", extra_args=extra_args)
    if result.returncode != 0:
        return JSONResponse(status_code=500, content={"status": "error", "step": "alerts_gnn_discord_summary", "command": cmd, "stdout_tail": result.stdout[-4000:], "stderr_tail": result.stderr[-4000:]})
    summary = read_json_if_exists(GNN_DISCORD_SUMMARY)
    if summary is None:
        return JSONResponse(status_code=500, content={"status": "error", "message": f"No se encontro {GNN_DISCORD_SUMMARY}"})
    return {
        "status": summary.get("status"),
        "step": "alerts_gnn_discord_summary",
        "modelType": summary.get("modelType"),
        "evaluatedRelationships": summary.get("evaluatedRelationships"),
        "anomalyRelationships": summary.get("anomalyRelationships"),
        "topSuspiciousIps": summary.get("topSuspiciousIps"),
        "topSuspiciousServices": summary.get("topSuspiciousServices"),
        "topSuspiciousRelations": summary.get("topSuspiciousRelations"),
        "topAnomalyWindows": summary.get("topAnomalyWindows"),
        "discordMessage": summary.get("discordMessage"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }


@app.post("/reports/generate-final-report")
def generate_final_report(request: GenerateFinalReportRequest | None = None):
    """
    Pipeline v2: genera reporte final interactivo sin credenciales embebidas.
    """
    request = request or GenerateFinalReportRequest()
    extra_args = ["--top-n", str(request.top_n)]
    if not request.include_html:
        extra_args.append("--skip-html")
    if not request.include_markdown:
        extra_args.append("--skip-markdown")
    if not request.include_tables:
        extra_args.append("--skip-tables")
    if not request.include_interactive:
        extra_args.append("--skip-interactive")
    cmd, result = run_python_script("scripts/reporting/generate_final_report.py", extra_args=extra_args)
    if result.returncode != 0:
        return JSONResponse(status_code=500, content={"status": "error", "step": "generate_final_report", "command": cmd, "stdout_tail": result.stdout[-4000:], "stderr_tail": result.stderr[-4000:]})
    summary = read_json_if_exists(FINAL_REPORT_SUMMARY)
    if summary is None:
        return JSONResponse(status_code=500, content={"status": "error", "message": f"No se encontro {FINAL_REPORT_SUMMARY}"})
    return {
        "status": summary.get("status"),
        "step": "generate_final_report",
        "message": "Workflow 05 completado correctamente. Reporte final y vistas Neo4j generados.",
        "outputDir": summary.get("outputDir"),
        "reportMarkdown": summary.get("reportMarkdown"),
        "reportHtml": summary.get("reportHtml"),
        "reportInteractiveHtml": summary.get("reportInteractiveHtml"),
        "summaryJson": str(FINAL_REPORT_SUMMARY),
        "dataJson": summary.get("dataJson"),
        "figuresGenerated": summary.get("figuresGenerated"),
        "interactiveGraphsGenerated": summary.get("interactiveGraphsGenerated"),
        "neo4jQueriesGenerated": summary.get("neo4jQueriesGenerated"),
        "globalViewGenerated": summary.get("globalViewGenerated"),
        "intranetViewGenerated": summary.get("intranetViewGenerated"),
        "dmzViewGenerated": summary.get("dmzViewGenerated"),
        "internetViewGenerated": summary.get("internetViewGenerated"),
        "noSecretsInHtml": summary.get("noSecretsInHtml"),
        "metricsIncluded": summary.get("metricsIncluded"),
        "modelType": summary.get("modelType"),
        "precision": summary.get("precision"),
        "recall": summary.get("recall"),
        "f1_score": summary.get("f1_score"),
        "pr_auc": summary.get("pr_auc"),
        "validation": summary.get("validation"),
        "stdout_tail": result.stdout[-3000:],
    }

