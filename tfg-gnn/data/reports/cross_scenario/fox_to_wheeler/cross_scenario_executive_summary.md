# Resumen ejecutivo FOX -> WHEELER

El experimento 5A evalua transferencia directa del modelo FOX Fold 3 a WHEELER. No se entrena con WHEELER, no se cambian features y el ground truth se usa solo para evaluacion.

F1 global zero-shot: **0.9364**. F1 sin dnsteal: **0.9853430446902257**. Dnsteal recall: **0.0**.

La comparacion con HARRISON permite comprobar si la caida de rendimiento se concentra de nuevo en exfiltracion DNS de baja senal NetFlow.
