# TFG - Grafos y GNN para detección de anomalías en tráfico de red

Repositorio principal del Trabajo Fin de Grado.

## Estructura

- `tfg-gnn/`: scripts Python, pandas, PyTorch Geometric y GraphIDS.
- `tfg-n8n/`: workflows exportados de n8n, payloads de prueba y notas.
- `tfg-neo4j/`: scripts Cypher, constraints, consultas y documentación de Neo4j.
- `docs/`: documentación general del proyecto.

## Flujo general

1. Preparación del dataset con Python/pandas.
2. Carga del dataset normalizado en Neo4j mediante n8n.
3. Construcción de capas de análisis en Neo4j.
4. Entrenamiento y evaluación GNN.
5. Importación de scores GNN a Neo4j.
6. Notificación de anomalías mediante n8n/Discord.
