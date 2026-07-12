# Experimento 6 - FOX + HARRISON limpio -> WHEELER

## Objetivo

Entrenar la misma arquitectura `pyg_gnn_v2_netflow` con trafico normal limpio de FOX Fold 3 y HARRISON pre-ataque limpio, y evaluar en WHEELER sin usar WHEELER en entrenamiento.

## Limpieza HARRISON

- Atacante excluido: `172.28.192.242`
- Relation-windows pre-ataque iniciales: 76103
- Eliminadas por atacante: 6427
- Eliminadas por ground truth malicioso: 0
- Relation-windows HARRISON limpias usadas: 69676

## Resultados WHEELER

- Precision global: 0.8830
- Recall global: 0.8986
- F1 global: 0.8908
- F1 sin dnsteal: 0.9348852577836047
- FP/FN: 5809 / 4948

## Comparativa

| experiment_id                                         | train_scenarios     | test_scenario | threshold_source                  | precision_global   | recall_global      | f1_global          | precision_without_dnsteal | recall_without_dnsteal | f1_without_dnsteal | FP   | FN   | FN_without_dnsteal | dnsteal_recall | dirb_recall        | cracking_recall    | network_scans_recall | service_scans_recall | notes                                                 | TP      | TN      | TP_without_dnsteal | FP_without_dnsteal | TN_without_dnsteal | wpscan_recall | webshell_recall | reverse_shell_recall | privilege_escalation_recall |
| ----------------------------------------------------- | ------------------- | ------------- | --------------------------------- | ------------------ | ------------------ | ------------------ | ------------------------- | ---------------------- | ------------------ | ---- | ---- | ------------------ | -------------- | ------------------ | ------------------ | -------------------- | -------------------- | ----------------------------------------------------- | ------- | ------- | ------------------ | ------------------ | ------------------ | ------------- | --------------- | -------------------- | --------------------------- |
| fox_fold_3_reference                                  | FOX                 | FOX           | FOX Fold 3 train p99              | 0.982197069075372  | 0.9946861003567904 | 0.9884021347615364 |                           |                        |                    | 475  | 140  |                    | 0.0            | 0.5609756097560976 | 0.9884009942004972 | 0.9990328820116054   | 0.9966996699669968   | Referencia interna FOX; no es cross-scenario.         |         |         |                    |                    |                    |               |                 |                      |                             |
| fox_to_harrison_zero_shot                             | FOX                 | HARRISON      | FOX Fold 3                        | 0.97716070609812   | 0.8368674225690865 | 0.90158906427646   |                           |                        |                    | 797  | 6647 |                    | 0.0            | 0.346154           | 0.059829           | 0.9993               | 0.9327               | Comparativa previa.                                   |         |         |                    |                    |                    |               |                 |                      |                             |
| experiment_5a_fox_to_wheeler_zero_shot                | FOX                 | WHEELER       | FOX Fold 3                        | 0.9781090308615804 | 0.8981415076941991 | 0.9364211245940866 | 0.9781090308615804        | 0.9926848601517382     | 0.9853430446902256 | 981  | 4971 | 323.0              | 0.0            | 0.6538461538461539 | 0.9996907854050712 | 0.999824088190454    | 0.994293645897594    | Zero-shot puro con threshold FOX Fold 3.              |         |         |                    |                    |                    |               |                 |                      |                             |
| experiment_5a_diagnostic_wheeler_pre_attack_threshold | FOX                 | WHEELER       | WHEELER pre-attack p99 diagnostic | 0.9704469483983796 | 0.8982644509558838 | 0.9329616072188645 | 0.9704469483983796        | 0.99282074510248       | 0.9815063585885724 | 1335 | 4965 | 317.0              | 0.0            | 0.6538461538461539 | 0.9996907854050712 | 0.9998827254603024   | 0.9947563232572486   | Diagnostico, no resultado principal.                  |         |         |                    |                    |                    |               |                 |                      |                             |
| experiment_6_fox_harrison_clean_to_wheeler            | FOX+HARRISON limpio | WHEELER       | combined clean train p99          | 0.8830339884020618 | 0.898612790197324  | 0.8907552784181503 | 0.8830339884020618        | 0.9932057524629148     | 0.9348852577836047 | 5809 | 4948 | 300.0              | 0.0            | 0.7884615384615384 | 0.9996907854050712 | 0.9999120440952269   | 0.9959901295496607   | Modelo nuevo experimental; WHEELER no usado en train. | 43855.0 | 88559.0 | 43855.0            | 5809.0             | 88559.0            | 1.0           | 1.0             |                      |                             |

## Recall por fase

| attack_phase         | ground_truth_relation_windows | detected_relation_windows | missed_relation_windows | recall             | mean_score         | max_score          |
| -------------------- | ----------------------------- | ------------------------- | ----------------------- | ------------------ | ------------------ | ------------------ |
| network_scans        | 34108                         | 34105                     | 3                       | 0.9999120440952269 | 18.216633577017287 | 18.63094139099121  |
| service_scans        | 6484                          | 6458                      | 26                      | 0.9959901295496607 | 18.275342367575686 | 19.753217697143555 |
| wpscan               | 3                             | 3                         | 0                       | 1.0                | 4.373777071634929  | 5.854836463928223  |
| dirb                 | 52                            | 41                        | 11                      | 0.7884615384615384 | 5.206281978350419  | 7.890164375305176  |
| webshell             | 2                             | 2                         | 0                       | 1.0                | 5.313143730163574  | 5.854836463928223  |
| cracking             | 3234                          | 3233                      | 1                       | 0.9996907854050712 | 18.148662898373885 | 19.547136306762695 |
| reverse_shell        | 0                             | 0                         | 0                       |                    |                    |                    |
| privilege_escalation | 0                             | 0                         | 0                       |                    |                    |                    |
| service_stop         | 0                             | 0                         | 0                       |                    |                    |                    |
| dnsteal              | 4648                          | 0                         | 4648                    | 0.0                | 0.9426830969430289 | 2.0867295265197754 |

## Dnsteal

```json
{
  "phase": "dnsteal",
  "totalRelations": 4648,
  "detectedZeroShot": 0,
  "detectedRecalibrated": 0,
  "recallZeroShot": 0.0,
  "recallRecalibrated": 0.0,
  "scoreStats": {
    "count": 4648,
    "mean": 0.9426830969430289,
    "median": 0.9573994278907776,
    "p50": 0.9573994278907776,
    "p75": 0.9844392836093903,
    "p90": 1.0002723455429077,
    "p95": 1.005770570039749,
    "p99": 1.0243868780136107,
    "max": 2.0867295265197754
  },
  "topPatterns": [
    {
      "src_ip": "172.27.183.254",
      "dst_ip": "172.27.181.218",
      "dst_port": 53,
      "protocol": "udp",
      "relations": 4648,
      "total_bytes": 9243239,
      "total_packets": 38366
    }
  ],
  "benignComparison": {
    "count": 16281,
    "mean": 1.0109970687824095,
    "median": 0.901016116142273,
    "p50": 0.901016116142273,
    "p75": 1.134713888168335,
    "p90": 1.329355239868164,
    "p95": 1.535231113433838,
    "p99": 2.407621526718141,
    "max": 4.076881408691406
  },
  "validation": "DNSTEAL WHEELER ANALYSIS OK"
}
```

## Dirb

```json
{
  "phase": "dirb",
  "totalRelations": 52,
  "detectedZeroShot": 41,
  "detectedRecalibrated": 41,
  "recallZeroShot": 0.7884615384615384,
  "recallRecalibrated": 0.7884615384615384,
  "scoreStats": {
    "count": 52,
    "mean": 5.206281978350419,
    "median": 6.334286689758301,
    "p50": 6.334286689758301,
    "p75": 7.618202447891235,
    "p90": 7.675362396240234,
    "p95": 7.7127715110778805,
    "p99": 7.814517183303833,
    "max": 7.890164375305176
  },
  "topPatterns": [
    {
      "src_ip": "10.38.243.125",
      "dst_ip": "192.168.2.114",
      "dst_port": 443,
      "protocol": "tcp",
      "relations": 17,
      "total_bytes": 511143283,
      "total_packets": 1863259
    },
    {
      "src_ip": "10.9.0.6",
      "dst_ip": "192.168.2.114",
      "dst_port": 443,
      "protocol": "tcp",
      "relations": 17,
      "total_bytes": 254621850,
      "total_packets": 932568
    },
    {
      "src_ip": "10.38.243.125",
      "dst_ip": "10.38.243.24",
      "dst_port": 443,
      "protocol": "tcp",
      "relations": 13,
      "total_bytes": 2647214,
      "total_packets": 6081
    },
    {
      "src_ip": "10.38.243.125",
      "dst_ip": "192.168.2.114",
      "dst_port": 80,
      "protocol": "tcp",
      "relations": 4,
      "total_bytes": 161094,
      "total_packets": 388
    },
    {
      "src_ip": "10.38.243.125",
      "dst_ip": "10.38.243.24",
      "dst_port": 80,
      "protocol": "tcp",
      "relations": 1,
      "total_bytes": 1948,
      "total_packets": 22
    }
  ],
  "benignComparison": {
    "count": 52859,
    "mean": 1.0885237971824546,
    "median": 0.7737805843353271,
    "p50": 0.7737805843353271,
    "p75": 1.3818665146827698,
    "p90": 2.1678421020507814,
    "p95": 2.556203579902648,
    "p99": 3.8612871837615934,
    "max": 18.286399841308594
  },
  "validation": "DIRB WHEELER ANALYSIS OK"
}
```
