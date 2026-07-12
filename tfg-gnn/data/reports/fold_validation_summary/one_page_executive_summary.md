# Resumen ejecutivo de una pagina

## Objetivo

Validar temporalmente `pyg_gnn_v2_netflow` con tres cantidades crecientes de trafico normal, sin cambiar arquitectura ni features.

## Resultados

| Evaluacion | Train edges | Test edges | Precision | Recall | F1-score | FP  | FN   | dnsteal recall |
| ---------- | ----------- | ---------- | --------- | ------ | -------- | --- | ---- | -------------- |
| Fold 1     | 12393       | 84102      | 0.9693    | 0.9225 | 0.9454   | 829 | 2201 | 0.0            |
| Fold 2     | 24692       | 67225      | 0.9775    | 0.9737 | 0.9756   | 603 | 707  | 0.0            |
| Fold 3     | 28586       | 61789      | 0.9822    | 0.9947 | 0.9884   | 475 | 140  | 0.0            |

## Conclusion principal

A mayor contexto normal en entrenamiento, mejor rendimiento global. Fold 3 obtiene el mejor equilibrio: precision 0.9822, recall 0.9947 y F1 0.9884, con 475 FP y 140 FN.

## Limitacion dnsteal

`dnsteal` mantiene recall 0.0 en todos los folds. El analisis raw indica que la exfiltracion DNS es UDP/53 de bajo volumen, muy parecida al DNS benigno, y con una inconsistencia temporal respecto a la ventana oficial de ataque.

## Siguiente paso

Antes de cambiar arquitectura o features, se recomienda medir generalizacion cross-scenario FOX -> HARRISON usando el mismo `pyg_gnn_v2_netflow`.
