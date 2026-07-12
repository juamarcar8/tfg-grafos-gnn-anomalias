# Codigo historico

Esta carpeta conserva las primeras generaciones del procesamiento, la construccion del dataset y los modelos utilizados en la comparativa experimental del TFG.

No forma parte del flujo operativo final. Se mantiene como codigo de referencia y para reproducir el baseline de aristas, `pyg_gnn_v1`, `pyg_gnn_v2` y los workflows 00-09 archivados.

Los endpoints legacy de FastAPI siguen apuntando a estos scripts para no perder compatibilidad con los exports historicos de n8n.

## Contenido

- `preprocessing/`: preparacion y validacion anterior basada en `tstat_etiquetado.csv` y GraphIDS.
- `gnn/`: preparacion, entrenamiento e inferencia de las generaciones anteriores de modelos.
- `neo4j/`: importadores anteriores de ventanas y puntuaciones.
- `analysis/`: generacion anterior de vistas y subgrafos explicativos.

Para el flujo final deben utilizarse los scripts situados fuera de `legacy/`.
