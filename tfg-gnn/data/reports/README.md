# Evidencias consolidadas

Esta carpeta contiene resultados pequeños y curados que permiten contrastar las cifras de la memoria sin distribuir los datasets ni las salidas masivas.

| Carpeta | Evidencia |
|---|---|
| `fold_validation_summary/` | Métricas de los tres folds, errores por fase y limitación `dnsteal` |
| `cross_scenario/` | Evaluaciones de FOX sobre HARRISON y WHEELER |
| `multi_scenario/` | Entrenamiento limpio FOX+HARRISON evaluado en WHEELER |
| `neo4j_to_pyg/` | Auditoría de características, paridad numérica y comparación Fold 3 |
| `final_project_state/` | Resumen compacto del estado final |

Los informes completos, HTML interactivos, diagnósticos y copias generadas por el frontend están excluidos mediante `.gitignore`. Se regeneran siguiendo [`../../../docs/despliegue_reproducible.md`](../../../docs/despliegue_reproducible.md).
