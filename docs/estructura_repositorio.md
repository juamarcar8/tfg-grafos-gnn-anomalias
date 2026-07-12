# Estructura del repositorio

Este documento identifica el propósito y el estado de publicación de cada bloque del TFG. La raíz reúne tres módulos ejecutables (`tfg-gnn`, `tfg-n8n` y `tfg-neo4j`), la configuración de despliegue y la documentación.

## Archivos de la raíz

| Ruta | Propósito |
|---|---|
| `README.md` | Presentación, arquitectura, resultados y acceso a la documentación |
| `.env.example` | Plantilla única de variables locales, sin secretos |
| `.gitignore` | Exclusión de datasets, credenciales, cachés y artefactos regenerables |
| `.gitattributes` | Normalización de texto y tratamiento binario de modelos e imágenes |
| `CITATION.cff` | Metadatos para citar el software desde GitHub |
| `SECURITY.md` | Reglas para credenciales, informes y pesos PyTorch |
| `.github/workflows/quality.yml` | Validación de sintaxis, JSON y build NVL en GitHub Actions |

`AGENTS.md`, si existe localmente, contiene instrucciones de trabajo para el asistente y está excluido de Git. No forma parte del entregable científico.

## Despliegue

`deployment/compose.yaml` define los contenedores `TFG-gnn`, `TFG-neo4j` y `TFG-n8n`, conectados mediante la red externa `tfg-net`. `deployment/Containerfile.gnn` construye el entorno Python CPU y `deployment/README.md` resume el arranque. La configuración privada se crea en la raíz como `.env` a partir de `.env.example`.

## Módulo `tfg-gnn`

### Código final

| Carpeta | Contenido |
|---|---|
| `scripts/preprocessing/` | Preparación y validación de FOX |
| `scripts/gnn/` | Entrenamiento/evaluación NetFlow, folds, generalización y Neo4j a PyG |
| `scripts/neo4j/` | Importación del grafo, puntuaciones y topología explicativa |
| `scripts/api/` | API FastAPI utilizada por n8n |
| `scripts/reporting/` | Informes, resúmenes científicos y exportación Neo4j NVL |
| `scripts/alerts/` | Generación del resumen para Discord |
| `scripts/common/` | Clasificación configurable de alcance de red |

### Código no operativo

| Carpeta | Estado |
|---|---|
| `scripts/legacy/` | Implementaciones necesarias para reproducir los modelos y workflows históricos; no pertenecen al flujo final |
| `scripts/experimental/` | Prototipos no conectados a la API final; requieren validación antes de usarse |

Cada una contiene un README propio que delimita su alcance.

### Configuración, modelos y evidencias

| Carpeta | Contenido |
|---|---|
| `configs/` | Reglas activas, plantilla reutilizable y contexto conocido de FOX; su README delimita el uso explicativo |
| `models/` | Pesos pequeños y metadatos de los modelos comparados, folds y prueba Neo4j a PyG |
| `data/README.md` | Estructura de entradas y salidas no versionadas |
| `data/reports/` | Evidencias consolidadas de folds, generalización y paridad, descritas en un README propio |
| `reports_nvl/` | Código fuente y datos públicos de demostración del visor Neo4j NVL |

Los modelos `.pt` se conservan como evidencia reproducible, pero solo deben cargarse desde una copia confiable. Los CSV masivos, puntuaciones, logs, bases y builds no se publican.

## Módulo `tfg-n8n`

| Carpeta | Estado |
|---|---|
| `workflows/` | Seis exports actuales 00-05, inactivos y sin credenciales |
| `workflows_legacy/` | Diez exports históricos 00-09 y su manifiesto |

Los workflows actuales llaman a FastAPI dentro de `tfg-net`. Los históricos se conservan únicamente para trazabilidad y no deben importarse como flujo activo.

## Módulo `tfg-neo4j`

`cypher/00_constraints.cypher` contiene restricciones e índices idempotentes. `cypher/manual_design_fox/` reúne consultas de lectura para la demostración; su README identifica el propósito y las precauciones de cada fichero.

## Documentación

La carpeta `docs/` mantiene solo documentación técnica vigente: despliegue, arquitectura, datos, GNN, evaluación, workflows, alcance de red, visualización y publicación. Los borradores de memoria, auditorías intermedias y duplicados no forman parte del repositorio público.

## Contenido local excluido

Pueden existir en una copia de trabajo, pero no se suben a GitHub:

- `.env` y credenciales;
- `data/raw/`, `data/processed/`, `data/gnn/`, `data/analysis/` y volcados Neo4j;
- informes HTML/JSON completos que puedan regenerarse;
- `node_modules/`, `dist/`, `.venv/`, `__pycache__/`, logs y carpetas temporales.

Antes de publicar se debe revisar `git status`, no el contenido total del disco: Git solo debe incluir los archivos descritos como versionables en este documento.
