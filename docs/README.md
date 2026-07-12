# Documentación técnica

Esta carpeta contiene únicamente la documentación necesaria para comprender, desplegar y reproducir la versión final del proyecto.

## Despliegue y arquitectura

- [`despliegue_reproducible.md`](despliegue_reproducible.md): preparación del entorno, contenedores Podman, datos, ejecución y validaciones.
- [`pipeline_v2.md`](pipeline_v2.md): separación entre fase experimental y fase operativa, componentes y flujo final.
- [`workflows_n8n_v2.md`](workflows_n8n_v2.md): inventario exacto de los seis workflows locales y sus endpoints.
- [`estructura_repositorio.md`](estructura_repositorio.md): mapa de carpetas, artefactos versionados y contenido local excluido.
- [`publicacion_github.md`](publicacion_github.md): comprobaciones, creación del repositorio público y verificación desde un clon limpio.

## Datos, modelo y evaluación

- [`metodologia_dataset_netflow.md`](metodologia_dataset_netflow.md): entradas, salidas, normalización y separación del ground truth.
- [`metodologia_gnn.md`](metodologia_gnn.md): representación PyTorch Geometric, arquitectura GNN y variables utilizadas.
- [`evaluacion_modelo.md`](evaluacion_modelo.md): estrategia de evaluación temporal, métricas y resultados de referencia.
- [`network_scope.md`](network_scope.md): clasificación opcional de activos y servicios para consulta y explicación.

## Informes y visualización

- [`reporte_visualizaciones.md`](reporte_visualizaciones.md): informes generados, frontend Neo4j NVL y reglas de seguridad.

Los documentos históricos, borradores de la memoria y auditorías intermedias no forman parte de la documentación técnica publicada. La fuente canónica del estado general sigue siendo el [`README.md`](../README.md) de la raíz.
