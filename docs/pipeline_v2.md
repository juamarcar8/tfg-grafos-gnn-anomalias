# Arquitectura y flujos del proyecto

## Dos fases complementarias

La fase experimental usa CSV normalizados, Python y PyTorch Geometric para controlar las divisiones temporales, las características del modelo, la limpieza del entrenamiento y la evaluación entre escenarios.

La fase operativa incorpora Neo4j como repositorio del grafo temporal, FastAPI como interfaz de operaciones y n8n como orquestador. Neo4j almacena, consulta y ayuda a explicar el grafo. PyTorch Geometric entrena e infiere fuera de Neo4j.

## Flujo orquestado actual

```text
CSV NetFlow crudos
-> Python: normalización y ventanas temporales
   |-> Neo4j: grafo temporal base
   `-> PyTorch Geometric: entrenamiento, puntuación y evaluación
       -> Neo4j: importación controlada de scores
-> informes, Neo4j NVL y resumen de alerta
```

El grafo base y el modelo parten de los artefactos NetFlow procesados. FastAPI ejecuta las operaciones Python y n8n realiza las peticiones HTTP que coordinan el flujo.

## Contenedores

| Contenedor | Función | Comunicación principal |
|---|---|---|
| `TFG-n8n` | Orquestación | HTTP a `http://TFG-gnn:8000` |
| `TFG-gnn` | Python, FastAPI, PyG e informes | Bolt a `bolt://TFG-neo4j:7687` |
| `TFG-neo4j` | Persistencia y consulta del grafo | Browser `7474`, Bolt `7687` |

Los tres servicios comparten la red Podman `tfg-net`.

## Workflows locales actuales

| Nº | Nombre exportado | Endpoint principal | Comportamiento actual |
|---:|---|---|---|
| 00 | Preparar Dataset FOX desde CSV Raw | `POST /dataset/prepare-netflow-fox` | Prepara y valida los CSV procesados |
| 01 | Importar ventanas temporales a Neo4j | `POST /neo4j/import-netflow-windows` | Escribe el grafo; `resetDatabase=false` |
| 02 | Entrenamiento y puntuacion modelo GNN | `POST /gnn/train-score-evaluate` | Entrena, puntúa y evalúa el modelo principal |
| 03 | Enriquecer Neo4j con scores GNN | `POST /neo4j/import-netflow-gnn-scores` | Importa explícitamente los scores principales |
| 04 | Notificar anomalias GNN en Discord | `POST /alerts/gnn-discord-summary` | Prepara el resumen; no realiza el envío |
| 05 | Generar reporte y vistas Neo4j | `POST /reports/generate-final-report` | Genera informes y datos de visualización |

## Extensión validada Neo4j→PyG

Se comprobó de forma independiente que Neo4j puede actuar como fuente del grafo para PyTorch Geometric. La validación FOX Fold 3 obtuvo:

- `101093` relaciones agregadas extraídas;
- `0` claves perdidas;
- `0` diferencias numéricas en los atributos principales;
- precision `0.98227`;
- recall `0.99469`;
- F1 `0.988439`.

Esta extensión se reproduce con `/gnn/train-from-neo4j` y con `extract_neo4j_graph_for_pyg.py`, `validate_neo4j_pyg_parity.py` y `train_score_evaluate_from_neo4j.py`, situados en `tfg-gnn/scripts/gnn/`. No está incluida en los seis workflows actuales. La prueba original no importó sus puntuaciones como activas, no sobrescribió `anomalyScore` ni `isAnomaly`, y no supone que todos los folds o experimentos entre escenarios se hayan repetido desde Neo4j.

## Reglas metodológicas

- `netflow_fox.csv` contiene tráfico y estructura.
- `validacion_fox.csv` solo interviene en la limpieza controlada, evaluación e informes.
- Etiquetas, fases, roles, atacante, contexto y clasificación de red no son variables de entrada.
- El umbral se obtiene del error de entrenamiento limpio, no de las etiquetas.
- Neo4j NVL y las alertas interpretan o comunican resultados; no modifican las métricas.
- El sistema es reproducible por lotes, no una plataforma SIEM completa en tiempo real.
