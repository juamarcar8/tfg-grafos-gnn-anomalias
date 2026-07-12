# Workflows n8n actuales

## Fuente y alcance

Los seis exports de `tfg-n8n/workflows/` se contrastaron el 12 de julio de 2026 con la instancia local `TFG-n8n`. La comprobación fue de solo lectura: se listaron y exportaron los workflows, sin ejecutarlos y sin acceder a sus credenciales.

Los JSON públicos:

- están inactivos por defecto;
- llaman a FastAPI mediante `http://TFG-gnn:8000`;
- no incluyen credenciales, tokens, identificadores de webhook ni metadatos internos;
- no incluyen los workflows de prueba ni los diez workflows históricos que también existían en la instancia local.

## Inventario exacto

| Nº | Archivo | Operaciones FastAPI | Efecto real |
|---:|---|---|---|
| 00 | `00 - Preparar Dataset FOX desde CSV Raw.json` | `GET /health`, `POST /dataset/prepare-netflow-fox`, `POST /dataset/validate-netflow-fox` | Prepara y valida los CSV procesados |
| 01 | `01 - Importar ventanas temporales a Neo4j.json` | `GET /health`, `POST /neo4j/import-netflow-windows` | Escribe el grafo temporal con `resetDatabase=false` |
| 02 | `02 - Entrenamiento y puntuacion modelo GNN.json` | `GET /health`, `POST /gnn/train-score-evaluate` | Entrena, puntúa y evalúa `pyg_gnn_v2_netflow`; operación costosa |
| 03 | `03 - Enriquecer Neo4j con scores GNN.json` | `GET /health`, `POST /neo4j/import-netflow-gnn-scores` | Importa explícitamente los scores del modelo principal en Neo4j |
| 04 | `04 - Notificar anomalias GNN en Discord.json` | `GET /health`, `POST /alerts/gnn-discord-summary` | Genera un resumen de alerta sin enviarlo |
| 05 | `05 - Generar reporte y vistas Neo4j.json` | `GET /health`, `POST /reports/generate-final-report` | Genera informes y datos de visualización |

## Secuencia y parámetros relevantes

```text
00 prepara y valida datos
-> 01 carga el grafo temporal
-> 02 entrena, puntúa y evalúa el modelo principal
-> 03 importa sus puntuaciones en Neo4j
-> 04 prepara el resumen de alerta
-> 05 genera informes y vistas
```

Aspectos que deben revisarse antes de ejecutar:

- el workflow 01 usa `resetDatabase=false` y no borra la base por defecto;
- el workflow 02 usa tráfico entre `2022-01-15T00:00:00` y `2022-01-16T23:59:59`, excluye la IP conocida del atacante para limpiar el entrenamiento y usa `safe_audit_only=false`, por lo que lanza entrenamiento real;
- el workflow 03 actualiza las puntuaciones activas a partir de `data/gnn/netflow_fox/gnn_scores.csv`;
- el workflow 04 usa `mode=offline_summary` y `notifyAndMark=false`: prepara el mensaje, pero no contiene un nodo Discord que lo envíe;
- el workflow 05 genera artefactos locales y no necesita credenciales en el navegador.

## Relación con Neo4j→PyG Fold 3

La prueba Neo4j→PyG Fold 3 está implementada mediante scripts y endpoints específicos:

```text
GET  /gnn/neo4j-pyg-status
POST /gnn/train-from-neo4j
POST /gnn/infer-from-neo4j
```

Esos endpoints no aparecen en los seis exports actuales. La prueba validó la paridad metodológica entre CSV/Python y la extracción desde Neo4j, pero sus puntuaciones no se importaron como activas. Por tanto, no debe describirse el workflow 02 actual como entrenamiento Fold 3 desde Neo4j.

## Configuración en n8n

1. Importar los seis JSON en `TFG-n8n`.
2. Confirmar que `TFG-n8n`, `TFG-gnn` y `TFG-neo4j` comparten `tfg-net`.
3. Comprobar que las peticiones usan `http://TFG-gnn:8000`.
4. Mantener los workflows inactivos hasta revisar parámetros, rutas y efectos de escritura.
5. Si se desea un envío real a Discord, añadir un nodo oficial después del resumen y asignarle una credencial creada localmente.
6. Volver a exportar y sanear cualquier modificación que deba conservarse en Git.

Los JSON de `tfg-n8n/workflows_legacy/` son históricos y no pertenecen a esta secuencia.
