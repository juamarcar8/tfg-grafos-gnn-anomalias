# Evaluación del modelo

## Unidad y procedimiento

La predicción se realiza sobre una comunicación agregada por ventana temporal, identificada mediante:

```text
window_id + src_ip + dst_ip + dst_port + protocol
```

El modelo calcula primero el error de reconstrucción y la puntuación de anomalía. Solo después se alinea la predicción con `validacion_fox.csv`. Si cualquiera de los flujos agrupados está etiquetado como anómalo, la relación agregada se evalúa como positiva.

La evaluación utiliza precision, recall, F1-score, PR-AUC, ROC-AUC, matriz de confusión y análisis por fase. El umbral activo se calcula mediante el percentil 99 del error de entrenamiento limpio, sin consultar las etiquetas.

## Evaluaciones temporales en FOX

La puntuación global inicial sobre las `101093` relaciones del escenario obtuvo F1 `0.9192`, pero incluye también el periodo empleado para aprender el comportamiento normal. Por ello, la evidencia principal procede de tres divisiones cronológicas con prueba posterior al entrenamiento:

| Evaluación | Precision | Recall | F1 | PR-AUC | ROC-AUC | FP | FN |
|---|---:|---:|---:|---:|---:|---:|---:|
| Fold 1 | 0.9693 | 0.9225 | 0.9454 | 0.9920 | 0.9941 | 829 | 2201 |
| Fold 2 | 0.9775 | 0.9737 | 0.9756 | 0.9961 | 0.9963 | 603 | 707 |
| Fold 3 CSV/Python | 0.9822 | 0.9947 | 0.9884 | 0.9985 | 0.9983 | 475 | 140 |
| Fold 3 Neo4j a PyG | 0.98227 | 0.99469 | 0.98844 | 0.99847 | 0.99836 | 473 | 140 |

Fold 3 es la evaluación temporal de referencia dentro de FOX. La ejecución Neo4j a PyG demuestra paridad operativa para ese fold concreto.

## Evaluación entre escenarios

| Entrenamiento -> evaluación | Precision | Recall | F1 | PR-AUC | ROC-AUC | FP | FN |
|---|---:|---:|---:|---:|---:|---:|---:|
| FOX -> HARRISON | 0.9772 | 0.8369 | 0.9016 | 0.8936 | 0.8555 | 797 | 6647 |
| FOX -> WHEELER | 0.9781 | 0.8981 | 0.9364 | 0.9343 | 0.9086 | 981 | 4971 |
| FOX+HARRISON -> WHEELER | 0.8830 | 0.8986 | 0.8908 | No consolidado | No consolidado | 5809 | 4948 |

Estas pruebas muestran transferencia parcial entre escenarios, no generalización universal. En WHEELER, el F1 sin `dnsteal` es `0.9853`; en el entrenamiento conjunto es `0.9349`.

## Limitación principal

`dnsteal` obtiene recall `0` en FOX, HARRISON y WHEELER. NetFlow agregado no contiene los dominios, la estructura de las consultas ni el contenido DNS necesarios para distinguir con claridad esa exfiltración del tráfico DNS legítimo.

Los resultados pertenecen a escenarios de laboratorio AIT y a un sistema por lotes. No demuestran el mismo rendimiento en una red empresarial real ni describen una plataforma completa de detección en tiempo real.
