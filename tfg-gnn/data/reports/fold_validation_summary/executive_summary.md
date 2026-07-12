# Resumen ejecutivo de validacion temporal

Se ejecutaron tres folds temporales con el modelo `pyg_gnn_v2_netflow` para comprobar la estabilidad del detector ante distintas cantidades de trafico normal previo al ataque. No se uso validacion cruzada aleatoria porque en deteccion de anomalias de red el orden temporal es parte del problema: mezclar ventanas futuras en entrenamiento produciria una evaluacion optimista y poco realista. Por ello, se uso validacion temporal por bloques.

Fold 1 entrena con un dia normal, Fold 2 con dos dias completos y Fold 3 con el maximo contexto normal previo al primer ataque. El patron observado es claro: al aumentar el contexto normal mejora el rendimiento global, bajan falsos positivos y falsos negativos, y Fold 3 obtiene el mejor equilibrio.

El ataque principal del dia 18 se detecta muy bien en todos los folds. En cambio, `dnsteal` mantiene recall 0.0. El analisis DNS y raw indica que la exfiltracion DNS tiene baja senal observable en NetFlow, se parece al DNS benigno y ademas presenta una inconsistencia temporal respecto a la ventana oficial etiquetada.

Para el TFG, esto refuerza dos ideas: el modelo GNN aprende bien anomalias estructurales/volumetricas, pero ciertos ataques de baja intensidad requieren features mas especificas. El siguiente experimento recomendado es medir generalizacion cross-scenario FOX -> HARRISON con el mismo modelo, antes de cambiar arquitectura o features.

## Tabla resumen

| Evaluacion         | Train                             | Test                         | Train edges | Test edges | Threshold | Anomalias detectadas | Precision | Recall | F1-score | PR-AUC | ROC-AUC | TP    | FP  | TN    | FN   | dnsteal recall |
| ------------------ | --------------------------------- | ---------------------------- | ----------- | ---------- | --------- | -------------------- | --------- | ------ | -------- | ------ | ------- | ----- | --- | ----- | ---- | -------------- |
| Pipeline principal | 2022-01-15 -> 2022-01-16          | dataset completo             | 24692       |            | 2.3123    | 27135                | 0.9663    | 0.8764 | 0.9192   | 0.9815 | 0.99    | 26221 | 914 | 70261 | 3697 |                |
| Fold 1             | 2022-01-15                        | 2022-01-16 -> 2022-01-19     | 12393       | 84102      | 2.2605    | 27046                | 0.9693    | 0.9225 | 0.9454   | 0.992  | 0.9941  | 26217 | 829 | 54855 | 2201 | 0.0            |
| Fold 2             | 2022-01-15 -> 2022-01-16          | 2022-01-17 -> 2022-01-19     | 24692       | 67225      | 2.3096    | 26811                | 0.9775    | 0.9737 | 0.9756   | 0.9961 | 0.9963  | 26208 | 603 | 39707 | 707  | 0.0            |
| Fold 3             | 2022-01-15 -> 2022-01-17 09:04:45 | 2022-01-17 09:04:46 -> final | 28586       | 61789      | 2.3708    | 26681                | 0.9822    | 0.9947 | 0.9884   | 0.9985 | 0.9983  | 26206 | 475 | 34968 | 140  | 0.0            |
