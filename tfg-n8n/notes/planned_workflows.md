# Workflows finales previstos

## 01 - Import Time Windows To Neo4j
Entrada: `tfg-gnn/data/processed/fox/tstat_etiquetado.csv`

Objetivo:
- Leer CSV normalizado.
- Agrupar por ventanas temporales de 1 minuto.
- Crear `Device`, `Service`, `TimeWindow`.
- Crear relaciones `CONSUMES` y `OFFERS`.

## 02 - Build Neo4j Analysis Layers
Objetivo:
- Crear subredes.
- Crear topología pre-ataque.
- Crear topología durante ataque.
- Detectar servicios nuevos y relaciones nuevas.

## 03 - Run GNN Detection Pipeline
Objetivo:
- Lanzar entrenamiento/evaluación GNN desde n8n o manualmente.

## 04 - Import GNN Scores To Neo4j
Objetivo:
- Importar `fox_window_scores.csv`.
- Actualizar nodos `TimeWindow`.
- Crear relaciones `GNN_ANOMALOUS_FLOW`.

## 05 - Notify GNN Anomalies To Discord
Objetivo:
- Buscar ventanas anómalas no notificadas.
- Enviar alerta a Discord.
- Marcar como notificadas.
