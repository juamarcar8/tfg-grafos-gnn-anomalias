# Modelos consolidados

Se conservan los pesos, configuraciones y métricas de los modelos utilizados en la comparativa experimental. Todos los pesos son pequeños y forman parte de la evidencia reproducible del TFG.

| Ruta | Papel |
|---|---|
| `baselines/edge_autoencoder_baseline_v1/` | Autoencoder de aristas de referencia; no es una GNN real |
| `fox_pyg_gnn_v1/` | Primera GNN con PyTorch Geometric |
| `fox_pyg_gnn_v2/` | GNN edge-aware previa |
| `fox_gnn_v2_netflow/` | Modelo principal y folds temporales |
| `neo4j_gnn_v2_netflow/` | Modelo de la validación Neo4j a PyG Fold 3 |
| `fox_harrison_gnn_v2_netflow/` | Experimento combinado entre escenarios |

El baseline se conserva únicamente en `baselines/edge_autoencoder_baseline_v1/`. La antigua copia `fox_gnn/` era idéntica y se retiró para evitar duplicidad.

Los archivos `.pt` deben cargarse únicamente desde una copia confiable del repositorio, ya que el formato de serialización de PyTorch no debe tratarse como contenido arbitrario de terceros.
