# Resumen ejecutivo cross-scenario FOX -> HARRISON

Se aplico el modelo `pyg_gnn_v2_netflow` entrenado en FOX Fold 3 sobre HARRISON sin reentrenar. Se evaluaron dos variantes: zero-shot con threshold FOX y recalibracion diagnostica con threshold p99 pre-ataque de HARRISON.

| Experimento    | Precision          | Recall             | F1                 | FP  | FN   | dnsteal recall | dirb recall         |
| -------------- | ------------------ | ------------------ | ------------------ | --- | ---- | -------------- | ------------------- |
| FOX Fold 3     | 0.982197069075372  | 0.9946861003567904 | 0.9884021347615365 | 475 | 140  | 0.0            | 0.5609756097560976  |
| 4A zero-shot   | 0.9771607060981201 | 0.8368674225690865 | 0.9015890642764601 | 797 | 6647 | 0.0            | 0.34615384615384615 |
| 4B recalibrado | 0.9728981827518329 | 0.8369655917145241 | 0.8998271745009828 | 950 | 6643 | 0.0            | 0.34615384615384615 |

La conclusion metodologica depende de la diferencia entre 4A y 4B: si recalibrar mejora, el modelo transfiere parcialmente y el problema principal es calibracion de scores; si no mejora, hay shift fuerte de escenario.
