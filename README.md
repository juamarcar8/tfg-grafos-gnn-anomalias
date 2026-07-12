# TFG - Grafos y GNN para detección de anomalías en tráfico de red

Repositorio del Trabajo Fin de Grado:

**Análisis de tráfico de red mediante grafos y redes neuronales para la detección de anomalías**.

El proyecto transforma tráfico NetFlow en un grafo temporal, entrena una red neuronal de grafos con PyTorch Geometric y ofrece una capa operativa de consulta, visualización e informes. La solución separa la experimentación metodológica de la orquestación reproducible y mantiene el ground truth fuera de las características del modelo.

El entorno de referencia usa **Podman**.

## Contenido del repositorio

| Ruta | Contenido versionable |
|---|---|
| `tfg-gnn/` | Código Python, FastAPI, modelos consolidados y frontend Neo4j NVL |
| `tfg-n8n/workflows/` | Seis exports actuales de n8n, del 00 al 05 |
| `tfg-n8n/workflows_legacy/` | Diez workflows históricos, del 00 al 09 |
| `tfg-neo4j/` | Restricciones, índices y consultas Cypher |
| `deployment/` | Definición reproducible de los tres contenedores Podman |
| `docs/` | Documentación de arquitectura, despliegue y reproducción |
| `.github/workflows/` | Comprobaciones estáticas sin entrenamiento ni acceso a servicios |

Los datasets, CSV procesados, puntuaciones masivas, logs, cachés y builds no se publican. La estructura necesaria para regenerarlos se describe en [`tfg-gnn/data/README.md`](tfg-gnn/data/README.md). Los pesos consolidados sí se conservan porque son pequeños y forman parte de la evidencia reproducible.

## Inicio rápido

1. Copiar `.env.example` como `.env` y sustituir todos los marcadores por valores locales seguros.
2. Descargar el dataset y situar sus CSV como indica [`tfg-gnn/data/README.md`](tfg-gnn/data/README.md).
3. Crear la red `tfg-net` y levantar los servicios descritos en [`docs/despliegue_reproducible.md`](docs/despliegue_reproducible.md).
4. Importar en n8n los seis JSON de `tfg-n8n/workflows/` y revisar sus parámetros antes de ejecutarlos.

Las credenciales se configuran fuera del repositorio. No se versionan `.env`, tokens, contraseñas ni webhooks.

## Arquitectura

### Flujo orquestado actual

Los seis workflows desplegados coordinan el siguiente recorrido:

```text
CSV NetFlow crudos
-> normalización y ventanas temporales en Python
   |-> grafo temporal base en Neo4j
   `-> entrenamiento, puntuación y evaluación en PyTorch Geometric
       -> importación controlada de las puntuaciones del modelo principal en Neo4j
-> informe final, vistas Neo4j NVL y resumen de alerta
```

La preparación del grafo y el entrenamiento parten de los artefactos NetFlow procesados. Neo4j almacena y permite consultar el grafo; PyTorch Geometric entrena e infiere fuera de Neo4j. FastAPI encapsula las operaciones y n8n realiza las peticiones HTTP que las coordinan.

### Extensión validada Neo4j→PyG

Además del flujo orquestado, se validó por separado la extracción directa `Neo4j -> PyTorch Geometric` usando FOX Fold 3:

- `101093` relaciones agregadas extraídas;
- `0` claves perdidas;
- `0` diferencias numéricas en los atributos principales;
- F1 `0.988439`, equivalente al Fold 3 CSV/Python.

Esta prueba demuestra la viabilidad de utilizar Neo4j como fuente del grafo para PyG. No forma parte de los seis workflows actuales, no recalcula todos los folds ni los experimentos entre escenarios y sus puntuaciones no se importaron como activas.

## Fases del proyecto

### Fase experimental

La fase experimental utiliza CSV normalizados, Python y PyTorch Geometric para controlar:

- las particiones temporales;
- las características permitidas;
- la auditoría de fugas de información;
- la evaluación con `validacion_fox.csv`;
- los folds temporales;
- la generalización de FOX a HARRISON y WHEELER.

El modelo principal es `pyg_gnn_v2_netflow`, una GNN real con `Data`, `x`, `edge_index`, `edge_attr` y propagación de mensajes mediante `GINEConv`.

### Fase operativa

La fase operativa incorpora:

- Neo4j como repositorio y capa de consulta del grafo temporal;
- FastAPI como interfaz controlada para ejecutar las operaciones Python;
- n8n como orquestador de los seis workflows actuales;
- Neo4j NVL e informes como capa de interpretación;
- un resumen de alerta preparado para conectarse a un nodo oficial de Discord.

El sistema funciona por lotes y constituye un demostrador reproducible, no una plataforma completa en tiempo real.

## Workflows n8n actuales

Los exports se contrastaron con la instancia local `TFG-n8n` el 12 de julio de 2026. Están inactivos, no contienen credenciales y llaman a `http://TFG-gnn:8000`.

| Nº | Archivo exportado | Operación real | Efecto |
|---:|---|---|---|
| 00 | `00 - Preparar Dataset FOX desde CSV Raw.json` | `/dataset/prepare-netflow-fox` y `/dataset/validate-netflow-fox` | Prepara y valida los CSV procesados |
| 01 | `01 - Importar ventanas temporales a Neo4j.json` | `/neo4j/import-netflow-windows` | Importa el grafo con `resetDatabase=false` |
| 02 | `02 - Entrenamiento y puntuacion modelo GNN.json` | `/gnn/train-score-evaluate` | Entrena, puntúa y evalúa `pyg_gnn_v2_netflow`; es costoso |
| 03 | `03 - Enriquecer Neo4j con scores GNN.json` | `/neo4j/import-netflow-gnn-scores` | Importa de forma explícita los scores del modelo principal |
| 04 | `04 - Notificar anomalias GNN en Discord.json` | `/alerts/gnn-discord-summary` | Genera el resumen; el export no envía el mensaje |
| 05 | `05 - Generar reporte y vistas Neo4j.json` | `/reports/generate-final-report` | Genera informes y datos para visualización |

El workflow 04 usa `mode=offline_summary` y `notifyAndMark=false`. Para enviar realmente una alerta debe añadirse y configurarse localmente un nodo oficial de Discord; el repositorio no contiene esa credencial.

El workflow 02 reproduce la estrategia principal con entrenamiento del 15 al 16 de enero. No reproduce Fold 3 ni lee el grafo desde Neo4j; esa prueba utiliza los endpoints separados indicados más abajo.

## Workflows históricos

El flujo anterior 00-09 se conserva en `tfg-n8n/workflows_legacy/` para trazabilidad. No debe importarse junto al conjunto actual. Su manifiesto explica qué funciones se consolidaron o retiraron.

## API FastAPI

La API está en `tfg-gnn/scripts/api/pipeline_api.py`.

### Endpoints usados por los seis workflows

- `GET /health`
- `POST /dataset/prepare-netflow-fox`
- `POST /dataset/validate-netflow-fox`
- `POST /neo4j/import-netflow-windows`
- `POST /gnn/train-score-evaluate`
- `POST /neo4j/import-netflow-gnn-scores`
- `POST /alerts/gnn-discord-summary`
- `POST /reports/generate-final-report`

### Endpoints de la extensión Neo4j→PyG

- `GET /gnn/neo4j-pyg-status`
- `POST /gnn/train-from-neo4j`
- `POST /gnn/infer-from-neo4j`

Estos tres endpoints permiten reproducir o inspeccionar la validación Neo4j→PyG, pero no están invocados por los seis exports actuales.

La API conserva además endpoints de compatibilidad para workflows históricos y utilidades analíticas. Están documentados en el código y no deben confundirse con la secuencia vigente.

## Resultados principales

### Estrategia inicial `pyg_gnn_v2_netflow`

| Métrica | Valor |
|---|---:|
| Precision | 0.9663 |
| Recall | 0.8764 |
| F1-score | 0.9192 |
| PR-AUC | 0.9815 |
| ROC-AUC | 0.9900 |
| TP / FP / TN / FN | 26221 / 914 / 70261 / 3697 |
| Umbral | 2.312274825572971 |

### FOX Fold 3 CSV/Python

| Métrica | Valor |
|---|---:|
| Precision | 0.9822 |
| Recall | 0.9947 |
| F1-score | 0.9884 |
| PR-AUC | 0.9985 |
| ROC-AUC | 0.9983 |
| TP / FP / TN / FN | 26206 / 475 / 34968 / 140 |

### FOX Fold 3 Neo4j→PyG

| Métrica | Valor |
|---|---:|
| Precision | 0.9822706998013419 |
| Recall | 0.9946861003567904 |
| F1-score | 0.9884394153701085 |
| PR-AUC | 0.9984739256113172 |
| ROC-AUC | 0.9983551908394548 |
| TP / FP / TN / FN | 26206 / 473 / 34970 / 140 |

### Generalización entre escenarios

| Experimento | Precision | Recall | F1 | PR-AUC | ROC-AUC | Observación |
|---|---:|---:|---:|---:|---:|---|
| FOX -> HARRISON | 0.9772 | 0.8369 | 0.9016 | 0.8936 | 0.8555 | Generalización parcial; `dnsteal` no se detecta |
| FOX -> WHEELER | 0.9781 | 0.8981 | 0.9364 | 0.9343 | 0.9086 | F1 sin `dnsteal`: 0.9853 |
| FOX+HARRISON -> WHEELER | 0.8830 | 0.8986 | 0.8908 | n/d | n/d | Aumentan los falsos positivos; F1 sin `dnsteal`: 0.9349 |

## Seguridad metodológica

- `netflow_fox.csv` contiene tráfico y atributos estructurales.
- `validacion_fox.csv` se usa para limpieza controlada del entrenamiento, evaluación e informes; no alimenta `x` ni `edge_attr`.
- Etiquetas, fases, roles, atacante, `malicious`, `scope`, `networkZone`, `serviceKind` y contexto empresarial no son características del modelo.
- La IP conocida del atacante solo se usa para evitar contaminación del entrenamiento y para interpretar resultados.
- El umbral se obtiene del error del entrenamiento limpio, no de las etiquetas.
- Neo4j NVL, los informes y las alertas ayudan a interpretar o comunicar; no mejoran las métricas.
- La limitación `dnsteal` permanece explícita: NetFlow agregado no incluye dominios ni contenido DNS.

## Neo4j y visualización

Neo4j almacena `Device`, `Service`, `TimeWindow` y `OBSERVED_IN_WINDOW`, además de las puntuaciones que se importen explícitamente. La capa de topología y contexto se usa después del modelo para consulta y explicación.

El frontend de `tfg-gnn/reports_nvl/` consume JSON estático generado desde Neo4j. El navegador no se conecta directamente a la base ni recibe credenciales.

## Reproducción y publicación

- Guía completa: [`docs/despliegue_reproducible.md`](docs/despliegue_reproducible.md)
- Arquitectura: [`docs/pipeline_v2.md`](docs/pipeline_v2.md)
- Workflows n8n: [`docs/workflows_n8n_v2.md`](docs/workflows_n8n_v2.md)
- Estructura del repositorio: [`docs/estructura_repositorio.md`](docs/estructura_repositorio.md)
- Publicación en GitHub: [`docs/publicacion_github.md`](docs/publicacion_github.md)
- Política de seguridad: [`SECURITY.md`](SECURITY.md)

Antes de publicar o reproducir, revisar los avisos de la guía de despliegue. Ningún workflow se ejecuta automáticamente al clonar el repositorio.
