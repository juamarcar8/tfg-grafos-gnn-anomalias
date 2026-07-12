# Codigo experimental no integrado

Esta carpeta contiene implementaciones desarrolladas y verificadas parcialmente que no estan conectadas al flujo operativo final.

No deben presentarse como parte activa del sistema sin una validacion adicional y una actualizacion explicita de la API y de los workflows.

- `neo4j/import_netflow_gnn_scores_safe.py`: prototipo de importacion controlada con simulacion, comprobacion previa de claves y trazabilidad mediante `GnnModelRun`.
