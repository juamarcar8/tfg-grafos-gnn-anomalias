# Resumen ejecutivo Neo4j -> PyG

Durante la fase experimental se construyó el grafo directamente en Python/PyTorch Geometric para controlar con precisión las particiones temporales, las features y la auditoría de leakage. Una vez validado el modelo, se incorpora Neo4j como repositorio operativo del grafo temporal, desde el que se extraen las relaciones y atributos necesarios para entrenar o inferir con PyTorch Geometric.

Neo4j no sustituye a PyTorch Geometric: actúa como repositorio central del grafo temporal. El entrenamiento y la inferencia siguen ejecutándose fuera de Neo4j, con la misma arquitectura `pyg_gnn_v2_netflow` y las mismas features de tráfico/estructura.

## Resultado de la prueba

- Modelo: `pyg_gnn_v2_netflow`
- Train: `2022-01-15T00:00:00` -> `2022-01-17T09:04:45`
- Test: `2022-01-17T09:04:46` -> `2022-01-19T23:59:59`
- Relation-windows evaluadas: `61789`
- Threshold: `2.372119212150577`
- Precision: `0.9822706998013419`
- Recall: `0.9946861003567904`
- F1: `0.9884394153701085`
- PR-AUC: `0.9984739256113172`
- ROC-AUC: `0.9983551908394548`

## Conclusión

Esta prueba permite defender la arquitectura final `Neo4j -> PyG -> resultados` sin recalcular todos los folds ni los experimentos cross-scenario. Los experimentos previos validan el modelo; esta ejecución valida la operacionalización desde Neo4j.

Comparación detallada: `/workspace/tfg-gnn/data/reports/neo4j_to_pyg/fox_fold3/neo4j_vs_csv_fold3_comparison.md`
