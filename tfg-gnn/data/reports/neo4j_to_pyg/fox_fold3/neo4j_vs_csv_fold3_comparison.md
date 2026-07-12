# Comparación Fold 3: CSV/Python vs Neo4j/PyG

| Source | Train edges | Test edges | Threshold | Precision | Recall | F1 | PR-AUC | ROC-AUC | TP | FP | TN | FN | dnsteal | network_scans | service_scans | dirb | cracking |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| csv_python_original_fold3 | 28586 | 61789 | 2.3708091735839987 | 0.982197069075372 | 0.9946861003567904 | 0.9884021347615365 | 0.9984672689844387 | 0.9983474159994883 | 26206 | 475 | 34968 | 140 | 0.0 | 0.9990328820116054 | 0.9966996699669968 | 0.5609756097560976 | 0.9884009942004972 |
| neo4j_to_pyg_fold3 | 28586 | 61789 | 2.372119212150577 | 0.9822706998013419 | 0.9946861003567904 | 0.9884394153701085 | 0.9984739256113172 | 0.9983551908394548 | 26206 | 473 | 34970 | 140 | 0.0 | 0.9990328820116054 | 0.9966996699669968 | 0.5609756097560976 | 0.9884009942004972 |

## Interpretación

La prueba Neo4j -> PyG valida la arquitectura operativa si los conteos y métricas se mantienen en el mismo orden que Fold 3 original.
