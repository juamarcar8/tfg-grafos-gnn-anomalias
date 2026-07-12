# Estado final del proyecto

## Resumen ejecutivo

El TFG implementa un sistema reproducible para detectar anomalías en tráfico NetFlow mediante grafos y redes neuronales de grafos. La fase experimental validó el modelo `pyg_gnn_v2_netflow` con Python/PyTorch Geometric, folds temporales, auditoría de fugas de información y evaluación entre escenarios. La orquestación actual prepara los datos, importa el grafo, entrena y puntúa el modelo principal, importa sus scores y genera salidas interpretables. De forma separada, la prueba Neo4j→PyG demuestra que el grafo extraído desde Neo4j puede alimentar PyTorch Geometric con resultados equivalentes al Fold 3 original.

El flujo orquestado actual es:

```text
NetFlow -> Python -> grafo Neo4j + entrenamiento PyG -> scores -> Neo4j -> informes/NVL/resumen de alerta
```

La extensión validada añade el recorrido `Neo4j -> PyG` como fuente alternativa del grafo para Fold 3. Neo4j almacena, consulta y explica el grafo. PyTorch Geometric entrena e infiere fuera de Neo4j.

## Arquitectura final

| Capa | Tecnología | Función |
|---|---|---|
| Ingesta/preparación | Python/FastAPI | Normaliza NetFlow y genera ventanas |
| Persistencia grafo | Neo4j | Guarda `Device`, `Service`, `TimeWindow`, `OBSERVED_IN_WINDOW` |
| Modelo | PyTorch Geometric | Entrena/infiere con `edge_index`, `edge_attr` y message passing |
| Orquestación | n8n | Ejecuta workflows reproducibles |
| Visualización | Neo4j NVL | HTML interactivo desde JSON estático |
| Alertas | FastAPI/n8n | Prepara el resumen; el envío a Discord requiere un nodo local |

## Workflows finales

| Workflow | Función | Endpoint |
|---|---|---|
| 00 - Preparar Dataset FOX desde CSV Raw | Preprocesa NetFlow | `/dataset/prepare-netflow-fox` |
| 01 - Importar ventanas temporales a Neo4j | Carga grafo temporal | `/neo4j/import-netflow-windows` |
| 02 - Entrenamiento y puntuacion modelo GNN | Entrena, puntúa y evalúa el modelo principal | `/gnn/train-score-evaluate` |
| 03 - Enriquecer Neo4j con scores GNN | Importa explícitamente los scores principales | `/neo4j/import-netflow-gnn-scores` |
| 04 - Notificar anomalias GNN en Discord | Prepara el resumen sin enviarlo | `/alerts/gnn-discord-summary` |
| 05 - Generar reporte y vistas Neo4j | Genera informes y datos de análisis | `/reports/generate-final-report` |

Estos seis workflows corresponden a la instancia local verificada. La extensión Neo4j→PyG Fold 3 se conserva como validación independiente mediante scripts y endpoints, no como parte de esta secuencia n8n.

## Endpoints finales

| Endpoint | Uso |
|---|---|
| `GET /health` | Salud API |
| `GET /gnn/neo4j-pyg-status` | Estado de la prueba Neo4j->PyG |
| `POST /gnn/train-from-neo4j` | Entrena desde grafo extraído de Neo4j |
| `POST /gnn/infer-from-neo4j` | Prepara inferencia desde Neo4j en modo seguro |
| `POST /gnn/train-score-evaluate` | Entrenamiento, puntuación y evaluación del modelo principal |
| `POST /neo4j/import-netflow-gnn-scores` | Importación explícita de puntuaciones |
| `POST /reports/generate-final-report` | Genera informe final |

## Por qué se entrenó primero desde CSV/Python

Durante la fase experimental se construyó el grafo directamente en Python/PyTorch Geometric para controlar con precisión las particiones temporales, las características y la auditoría de fugas de información. Una vez validado el modelo, se incorporó Neo4j como repositorio operativo del grafo temporal y se comprobó por separado que sus relaciones y atributos podían extraerse para entrenar o inferir con PyTorch Geometric.

Este enfoque evita mezclar dos objetivos distintos: validar científicamente el modelo y, después, operacionalizarlo.

## Comparación Fold 3 CSV/Python vs Neo4j->PyG

| Fuente | Precision | Recall | F1 | PR-AUC | ROC-AUC | TP | FP | TN | FN |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CSV/Python Fold 3 | 0.9822 | 0.9947 | 0.9884 | 0.9985 | 0.9983 | 26206 | 475 | 34968 | 140 |
| Neo4j->PyG Fold 3 | 0.9822706998013419 | 0.9946861003567904 | 0.9884394153701085 | 0.9984739256113172 | 0.9983551908394548 | 26206 | 473 | 34970 | 140 |

La paridad obtenida demuestra que Neo4j puede actuar como fuente operativa del grafo para PyG sin introducir diferencias materiales. Esta prueba no recalcula todos los folds ni los experimentos entre escenarios, y sus puntuaciones no se importaron como activas.

## Resultados clave

| Experimento | Precision | Recall | F1 | Observación |
|---|---:|---:|---:|---|
| FOX principal | 0.9663 | 0.8764 | 0.9192 | Resultado inicial sobre el escenario completo |
| Fold 3 FOX | 0.9822 | 0.9947 | 0.9884 | Mejor validación temporal dentro de FOX |
| Fold 3 Neo4j->PyG | 0.98227 | 0.99469 | 0.98844 | Valida arquitectura operativa |
| FOX -> HARRISON | 0.9772 | 0.8369 | 0.9016 | Generalización parcial |
| FOX -> WHEELER | 0.9781 | 0.8981 | 0.9364 | F1 sin `dnsteal`: 0.9853 |
| FOX+HARRISON -> WHEELER | 0.8830 | 0.8986 | 0.8908 | Más falsos positivos |

## Limitaciones

- `dnsteal` no se detecta bien con las características NetFlow actuales.
- NetFlow no incluye payload DNS ni nombres de dominio.
- La visualización NVL es una capa de presentación, no una fuente de entrenamiento.
- El sistema funciona por lotes y es reproducible; no opera todavía en streaming en tiempo real.
- Los scores Neo4j->PyG Fold 3 no se importaron como activos.

## Siguiente paso recomendado

El siguiente paso recomendado es reproducir el despliegue desde una copia limpia del repositorio y, después, definir una importación no destructiva de puntuaciones asociada a un identificador de ejecución. Neo4j NVL se mantiene como frontend estático generado desde JSON y no requiere credenciales en el navegador.
