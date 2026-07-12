# Generalizacion entre escenarios FOX -> HARRISON

Tras cerrar la validacion temporal dentro de FOX, se realizo un experimento cross-scenario. El modelo `pyg_gnn_v2_netflow`, entrenado en FOX Fold 3, se aplico directamente a HARRISON sin modificar pesos, arquitectura ni features. Esto permite evaluar si el modelo aprende patrones generales de anomalia o si queda demasiado ajustado a la topologia de FOX.

Se compararon dos variantes: zero-shot puro con el threshold de FOX y una recalibracion no supervisada del threshold usando trafico pre-ataque de HARRISON. La segunda variante no es el resultado principal, sino un diagnostico de calibracion.

La tabla principal fue:

| Experimento    | Train scenario | Test scenario | Threshold source        | Precision          | Recall             | F1                 | PR-AUC             | ROC-AUC            | FP  | FN   | dnsteal recall | dirb recall         | scans recall       | cracking recall     | interpretacion                             |
| -------------- | -------------- | ------------- | ----------------------- | ------------------ | ------------------ | ------------------ | ------------------ | ------------------ | --- | ---- | -------------- | ------------------- | ------------------ | ------------------- | ------------------------------------------ |
| FOX Fold 3     | FOX            | FOX           | FOX Fold 3 train p99    | 0.982197069075372  | 0.9946861003567904 | 0.9884021347615365 | 0.9984672689844387 | 0.9983474159994883 | 475 | 140  | 0.0            | 0.5609756097560976  | 0.9978             | 0.9884              | Referencia temporal dentro de FOX          |
| 4A zero-shot   | FOX            | HARRISON      | FOX Fold 3              | 0.9771607060981201 | 0.8368674225690865 | 0.9015890642764601 | 0.8936399093592049 | 0.8554514790004103 | 797 | 6647 | 0.0            | 0.34615384615384615 | 0.965995265387479  | 0.05982905982905983 | Transferencia pura de threshold FOX        |
| 4B recalibrado | FOX            | HARRISON      | HARRISON pre-ataque p99 | 0.9728981827518329 | 0.8369655917145241 | 0.8998271745009828 | 0.8936399093592049 | 0.8554514790004103 | 950 | 6643 | 0.0            | 0.34615384615384615 | 0.9660101992305542 | 0.06837606837606838 | Diagnostico con calibracion no supervisada |

Este experimento ayuda a decidir el siguiente paso: si hay transferencia razonable, se puede avanzar hacia entrenamiento multi-scenario; si el rendimiento cae mucho, conviene analizar feature shift y posiblemente incorporar features mas robustas o especificas de DNS/web antes de cambiar la arquitectura.
