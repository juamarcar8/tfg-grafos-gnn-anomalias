# Módulo GNN y API

Este módulo contiene el procesamiento NetFlow, la construcción del grafo para PyTorch Geometric, los modelos GNN, la integración con Neo4j, la API FastAPI y la generación de informes.

El despliegue conjunto con Neo4j y n8n se documenta en [`../docs/despliegue_reproducible.md`](../docs/despliegue_reproducible.md).

## Estructura

| Ruta | Contenido |
|---|---|
| `scripts/preprocessing/` | Normalización y validación de los CSV del escenario |
| `scripts/gnn/` | Preparación de grafos, entrenamiento, inferencia y experimentos |
| `scripts/neo4j/` | Importación y enriquecimiento controlado de Neo4j |
| `scripts/api/` | Endpoints FastAPI utilizados por n8n |
| `scripts/reporting/` | Informes Markdown, HTML y NVL |
| `scripts/alerts/` | Preparación de resúmenes para Discord |
| `scripts/legacy/` | Código histórico, incluidas las vistas anteriores, para reproducir modelos y workflows archivados |
| `scripts/experimental/` | Prototipos no conectados al flujo operativo final |
| `configs/` | Configuración de alcance y topología del escenario |
| `models/` | Pesos y metadatos de los modelos consolidados |
| `reports_nvl/` | Frontend estático de visualización con Neo4j NVL |
| `data/` | Datos locales y resultados; véase `data/README.md` |

## Entorno Python

La versión de referencia es Python 3.11. Las dependencias verificadas están en `requirements.txt`.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

El proyecto se ejecutó en contenedores gestionados con Podman. La API puede iniciarse dentro del contenedor GNN con:

```powershell
podman exec -d -w /workspace/tfg-gnn TFG-gnn bash -lc "mkdir -p data/gnn && nohup uvicorn scripts.api.pipeline_api:app --host 0.0.0.0 --port 8000 > data/gnn/api.log 2>&1"
```

## Datos y modelos

Los datasets originales, CSV procesados y puntuaciones masivas no se versionan por tamaño. Los modelos consolidados sí se conservan porque sus pesos son pequeños, junto con sus configuraciones y métricas. La estructura esperada de los datos se documenta en `data/README.md`.

El modelo principal es `pyg_gnn_v2_netflow`. Neo4j almacena y permite consultar el grafo temporal; PyTorch Geometric es quien entrena e infiere.

Los endpoints utilizados por los workflows 00-09 archivados se mantienen por compatibilidad y ejecutan scripts bajo `scripts/legacy/`. No deben confundirse con los endpoints del conjunto actual ni con la extensión validada Neo4j→PyG.

## API FastAPI

Los seis workflows actuales utilizan estos endpoints:

| Método y ruta | Función |
|---|---|
| `GET /health` | Comprueba la disponibilidad de la API |
| `GET /dataset/check-raw-fox` | Comprueba que existen las entradas esperadas |
| `POST /dataset/prepare-netflow-fox` | Normaliza y separa los datos FOX |
| `POST /dataset/validate-netflow-fox` | Valida los artefactos procesados |
| `POST /neo4j/import-netflow-windows` | Importa el grafo temporal base |
| `POST /gnn/train-score-evaluate` | Entrena, puntúa y evalúa el modelo principal |
| `POST /neo4j/import-netflow-gnn-scores` | Importa explícitamente los scores del modelo principal |
| `POST /alerts/gnn-discord-summary` | Prepara el resumen de alertas |
| `POST /reports/generate-final-report` | Genera el informe final consolidado |

La extensión Neo4j→PyG utiliza `GET /gnn/neo4j-pyg-status`, `POST /gnn/train-from-neo4j` y `POST /gnn/infer-from-neo4j`. Está validada de forma independiente, pero esos endpoints no aparecen en los seis exports actuales.

`pipeline_api.py` conserva además endpoints para reproducir el flujo histórico y ejecutar utilidades analíticas. Se identifican en el código como compatibilidad y no forman parte de la secuencia actual 00-05.

## Seguridad metodológica

- `validacion_fox.csv` se usa para limpieza controlada, evaluación y reporting, no como entrada del modelo.
- Las etiquetas, fases, roles, IP atacante y contexto empresarial no son características de entrenamiento.
- Las credenciales se leen desde variables de entorno y nunca se incluyen en el repositorio.
- Los endpoints que escriben en Neo4j tienen opciones seguras y separadas de entrenamiento e inferencia.

## Validación rápida

Esta comprobación no entrena modelos ni accede a Neo4j:

```powershell
python -m compileall -q scripts
```
