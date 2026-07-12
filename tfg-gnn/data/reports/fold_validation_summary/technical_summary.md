# Informe tecnico de folds temporales

## 1. Contexto

El modelo evaluado es `pyg_gnn_v2_netflow`. En los tres folds se mantiene la misma arquitectura, las mismas features y la misma logica de auditoria de fuga. `validacion_fox.csv` se usa solo para limpieza controlada del entrenamiento, evaluacion y explicacion posterior; nunca entra como feature en `x`, `edge_attr` ni `edge_index`. La IP atacante se excluye del entrenamiento y permanece en test. Los scores experimentales no se importaron a Neo4j ni sustituyen al modelo activo.

## 2. Diseno de validacion temporal

| Fold | Train | Test | Objetivo |
| --- | --- | --- | --- |
| Fold 1 | 2022-01-15 | 2022-01-16 -> 2022-01-19 | Ver si un dia normal basta |
| Fold 2 | 2022-01-15 -> 2022-01-16 | 2022-01-17 -> 2022-01-19 | Evaluacion temporal base |
| Fold 3 | 2022-01-15 -> 2022-01-17 09:04:45 | 2022-01-17 09:04:46 -> final | Maximo contexto normal pre-ataque |

## 3. Tabla comparativa global

| Evaluacion         | Train                             | Test                         | Train edges | Test edges | Threshold | Anomalias detectadas | Precision | Recall | F1-score | PR-AUC | ROC-AUC | TP    | FP  | TN    | FN   | dnsteal recall |
| ------------------ | --------------------------------- | ---------------------------- | ----------- | ---------- | --------- | -------------------- | --------- | ------ | -------- | ------ | ------- | ----- | --- | ----- | ---- | -------------- |
| Pipeline principal | 2022-01-15 -> 2022-01-16          | dataset completo             | 24692       |            | 2.3123    | 27135                | 0.9663    | 0.8764 | 0.9192   | 0.9815 | 0.99    | 26221 | 914 | 70261 | 3697 |                |
| Fold 1             | 2022-01-15                        | 2022-01-16 -> 2022-01-19     | 12393       | 84102      | 2.2605    | 27046                | 0.9693    | 0.9225 | 0.9454   | 0.992  | 0.9941  | 26217 | 829 | 54855 | 2201 | 0.0            |
| Fold 2             | 2022-01-15 -> 2022-01-16          | 2022-01-17 -> 2022-01-19     | 24692       | 67225      | 2.3096    | 26811                | 0.9775    | 0.9737 | 0.9756   | 0.9961 | 0.9963  | 26208 | 603 | 39707 | 707  | 0.0            |
| Fold 3             | 2022-01-15 -> 2022-01-17 09:04:45 | 2022-01-17 09:04:46 -> final | 28586       | 61789      | 2.3708    | 26681                | 0.9822    | 0.9947 | 0.9884   | 0.9985 | 0.9983  | 26206 | 475 | 34968 | 140  | 0.0            |

## 4. Mejora progresiva

| Comparacion      | Delta precision | Delta recall | Delta F1 | Reduccion FP | Reduccion FP % | Reduccion FN | Reduccion FN % |
| ---------------- | --------------- | ------------ | -------- | ------------ | -------------- | ------------ | -------------- |
| Fold 1 -> Fold 2 | 0.0082          | 0.0512       | 0.0302   | 226          | 27.26          | 1494         | 67.88          |
| Fold 2 -> Fold 3 | 0.0047          | 0.021        | 0.0128   | 128          | 21.23          | 567          | 80.2           |
| Fold 1 -> Fold 3 | 0.0128          | 0.0721       | 0.043    | 354          | 42.7           | 2061         | 93.64          |

## 5. Metricas por bloques

| Fold   | Bloque         | TP    | FP  | TN    | FN   | Precision | Recall | F1     | FPR    |
| ------ | -------------- | ----- | --- | ----- | ---- | --------- | ------ | ------ | ------ |
| Fold 1 | test completo  | 26217 | 829 | 54855 | 2201 | 0.9693    | 0.9225 | 0.9454 |        |
| Fold 1 | bloque benigno | 0     | 829 | 54855 | 0    | 0.0       | 0.0    | 0.0    | 0.0149 |
| Fold 1 | ataque dia 17  | 0     | 12  | 674   | 1    | 0.0       | 0.0    | 0.0    |        |
| Fold 1 | ataque dia 18  | 26205 | 33  | 1128  | 80   | 0.9987    | 0.997  | 0.9978 |        |
| Fold 2 | test completo  | 26208 | 603 | 39707 | 707  | 0.9775    | 0.9737 | 0.9756 |        |
| Fold 2 | bloque benigno | 0     | 603 | 39707 | 0    | 0.0       | 0.0    | 0.0    | 0.015  |
| Fold 2 | ataque dia 17  | 0     | 12  | 674   | 1    | 0.0       | 0.0    | 0.0    |        |
| Fold 2 | ataque dia 18  | 26206 | 25  | 1136  | 79   | 0.999     | 0.997  | 0.998  |        |
| Fold 3 | test completo  | 26206 | 475 | 34968 | 140  | 0.9822    | 0.9947 | 0.9884 |        |
| Fold 3 | bloque benigno | 0     | 475 | 34968 | 0    | 0.0       | 0.0    | 0.0    | 0.0134 |
| Fold 3 | ataque dia 17  | 0     | 10  | 676   | 1    | 0.0       | 0.0    | 0.0    |        |
| Fold 3 | ataque dia 18  | 26205 | 23  | 1138  | 80   | 0.9991    | 0.997  | 0.998  |        |

## 6. Recall por fase

| Fase                 | Fold 1 recall | Fold 2 recall | Fold 3 recall | Comentario                                                                       |
| -------------------- | ------------- | ------------- | ------------- | -------------------------------------------------------------------------------- |
| dnsteal              | 0.0           | 0.0           | 0.0           | Recall 0.0 en los tres folds; baja senal NetFlow y solapamiento con DNS benigno. |
| network_scans        | 0.999         | 0.999         | 0.999         | Recall muy alto; anomalia estructural/volumetrica clara.                         |
| service_scans        | 0.9966        | 0.9966        | 0.9967        | Recall muy alto; fanout y exploracion separan bien.                              |
| wpscan               | 0.5           | 0.5           | 0.5           | Recall parcial con muy pocos positivos evaluables.                               |
| dirb                 | 0.561         | 0.561         | 0.561         | Recall parcial; trafico web puede parecerse a actividad normal.                  |
| cracking             | 0.9892        | 0.9892        | 0.9884        | Recall muy alto; patron queda bien separado.                                     |
| service_stop         |               |               |               | Sin positivos evaluables o fase diluida.                                         |
| webshell             |               |               |               | Sin positivos evaluables en la agregacion relation-window.                       |
| reverse_shell        |               |               |               | Sin positivos evaluables en la agregacion relation-window.                       |
| privilege_escalation |               |               |               | Sin positivos evaluables en la agregacion relation-window.                       |

## 7. Analisis especifico de dnsteal

| Fold   | Relaciones dnsteal | Detectadas | No detectadas | Recall | Score medio dnsteal | Score max dnsteal | Threshold | DNS benigno media | DNS benigno p95 | DNS benigno p99 | DNS benigno max |
| ------ | ------------------ | ---------- | ------------- | ------ | ------------------- | ----------------- | --------- | ----------------- | --------------- | --------------- | --------------- |
| Fold 1 | 1985               | 0          | 1985          | 0.0    |                     |                   | 2.2605    |                   |                 |                 |                 |
| Fold 2 | 545                | 0          | 545           | 0.0    | 0.5408              | 0.5714            | 2.3096    | 0.1457            | 0.3942          | 0.8366          | 1.7269          |
| Fold 3 | 1                  | 0          | 1             | 0.0    | 0.4922              | 0.4922            | 2.3708    | 0.1606            | 0.4467          | 0.9093          | 1.6735          |

`dnsteal` mantiene recall 0.0 en los tres folds. En Fold 2 hay 545 relaciones `dnsteal` no detectadas, con score medio 0.5408 y maximo 0.5714 frente a threshold 2.3096. En Fold 3 queda una relacion-ventana evaluable, con score 0.4922 frente a threshold 2.3708. El DNS benigno en Fold 3 tiene media 0.1606, p95 0.4467, p99 0.9093 y maximo 1.6735: el score de `dnsteal` queda por debajo del threshold y solapa con DNS benigno. Bajar threshold detectaria parte del DNS malicioso, pero aumentaria falsos positivos DNS benignos.

## 8. Analisis raw de los 3 CSV

| Aspecto                             | Valor                                                                          |
| ----------------------------------- | ------------------------------------------------------------------------------ |
| CSV con data exfiltration           | udp_complete                                                                   |
| Aparece en tcp_complete             | False                                                                          |
| Aparece en tcp_nocomplete           | False                                                                          |
| Aparece en udp_complete             | True                                                                           |
| Flujos data exfiltration            | 14668                                                                          |
| Rango temporal                      | 2022-01-15 00:00:03.117595904 -> 2022-01-17 09:04:47.678829056                 |
| Bytes / paquetes                    | 7558720 bytes / 29344 packets                                                  |
| Mediana por flow                    | 515.0 bytes, 2.0 packets                                                       |
| Ventana oficial dnsteal             | 2022-01-17 09:04:48 -> 2022-01-17 10:00:00                                     |
| Flujos dentro/fuera ventana oficial | 0 dentro, 14668 antes, 0 despues                                               |
| DNS benigno raw                     | 79442 flows, media 288.7318 bytes/flow                                         |
| Conclusion raw                      | data_exfiltration_es_udp_53_y_presenta_patrones_netflow_cercanos_a_dns_benigno |

Esto no invalida el dataset, pero complica la evaluacion temporal de `dnsteal` a nivel de ventanas agregadas. El comportamiento NetFlow de la exfiltracion DNS es muy parecido a trafico DNS benigno.

## 9. Falsos positivos

| Fold   | FP  | Top FP src                                     | Top FP services                                                        |
| ------ | --- | ---------------------------------------------- | ---------------------------------------------------------------------- |
| Fold 1 | 829 | 192.168.128.4; 172.17.130.196; 192.168.131.228 | 192.168.128.170:25/tcp; 172.17.130.37:443/tcp; 192.168.129.212:25/tcp  |
| Fold 2 | 603 | 192.168.128.4; 172.17.130.196; 192.168.128.195 | 54.171.230.55:443/tcp; 172.17.130.37:443/tcp; 192.168.128.170:25/tcp   |
| Fold 3 | 475 | 192.168.128.4; 172.17.130.196; 192.168.128.195 | 54.171.230.55:443/tcp; 192.168.128.170:25/tcp; 172.17.130.196:1194/udp |

Los falsos positivos bajan de 829 en Fold 1 a 603 en Fold 2 y 475 en Fold 3. La causa probable es que mas contexto normal reduce la sorpresa ante trafico benigno de firewall, VPN, correo, HTTPS o relaciones poco frecuentes.

## 10. Falsos negativos

| Fold   | FN   | Top FN src                                      | Top FN services                                                     |
| ------ | ---- | ----------------------------------------------- | ------------------------------------------------------------------- |
| Fold 1 | 2201 | 192.168.255.254; 192.168.130.77; 172.17.130.196 | 192.168.130.77:53/udp; 91.189.89.198:123/udp; 172.17.130.37:443/tcp |
| Fold 2 | 707  | 192.168.255.254; 192.168.130.77; 172.17.130.196 | 192.168.130.77:53/udp; 91.189.89.198:123/udp; 172.17.130.37:443/tcp |
| Fold 3 | 140  | 192.168.130.77; 172.17.130.196; 192.168.255.254 | 91.189.89.198:123/udp; 172.17.130.37:443/tcp; 91.189.89.199:123/udp |

Los falsos negativos bajan de 2201 a 707 y despues a 140. En Fold 1 y Fold 2 estan dominados por `dnsteal`; en Fold 3 quedan pocos FN, pero `dnsteal` sigue sin detectarse.

## 11. Conclusiones tecnicas

- La validacion temporal confirma que el modelo no depende de una unica particion.
- El rendimiento mejora al ampliar el contexto normal de entrenamiento.
- Fold 3 es el mejor experimento temporal dentro de FOX.
- El modelo detecta muy bien anomalias estructurales y de volumen.
- `dnsteal` queda como limitacion principal por baja senal observable y similitud con DNS legitimo.
- Para detectar mejor `dnsteal` harian falta features DNS especificas, ventanas mas finas o informacion de dominio/payload si estuviera disponible.
- El siguiente experimento de mas valor es cross-scenario FOX -> HARRISON con el mismo modelo.

## Warnings

- Artefacto no encontrado: /workspace/tfg-gnn/data/gnn/netflow_fox/folds/fold_01_short_train/dns_detection_summary.json
- Artefacto no encontrado: /workspace/tfg-gnn/data/gnn/netflow_fox/folds/fold_01_short_train/raw_dns_dnsteal_analysis.json
- Artefacto no encontrado: /workspace/tfg-gnn/data/gnn/netflow_fox/folds/fold_01_short_train/errors/error_analysis_summary.json
- Artefacto no encontrado: /workspace/tfg-gnn/data/gnn/netflow_fox/folds/fold_02_base_train/raw_dns_dnsteal_analysis.json
