# Experimento 5A - FOX -> WHEELER

## Objetivo

Aplicar el modelo `pyg_gnn_v2_netflow` entrenado en FOX Fold 3 sobre WHEELER sin reentrenar ni ajustar pesos. El resultado principal usa el threshold FOX (`2.3708`). La recalibracion con WHEELER pre-ataque es solo diagnostica.

## Resultados principales

- Zero-shot precision: 0.9781
- Zero-shot recall: 0.8981
- Zero-shot F1: 0.9364
- F1 sin dnsteal: 0.9853430446902257
- Recalibrado F1: 0.9330
- Dnsteal recall: 0.0
- Dirb recall: 0.6538461538461539

## Comparativa

| experiment_id                                         | train_scenarios | test_scenario | threshold_source                  | precision_global   | recall_global      | f1_global          | precision_without_dnsteal | recall_without_dnsteal | f1_without_dnsteal | FP   | FN   | FN_without_dnsteal | dnsteal_recall | dirb_recall        | cracking_recall    | network_scans_recall | service_scans_recall | notes                                         |
| ----------------------------------------------------- | --------------- | ------------- | --------------------------------- | ------------------ | ------------------ | ------------------ | ------------------------- | ---------------------- | ------------------ | ---- | ---- | ------------------ | -------------- | ------------------ | ------------------ | -------------------- | -------------------- | --------------------------------------------- |
| fox_fold_3_reference                                  | FOX             | FOX           | FOX Fold 3 train p99              | 0.982197069075372  | 0.9946861003567904 | 0.9884021347615365 |                           |                        |                    | 475  | 140  |                    | 0.0            | 0.5609756097560976 | 0.9884009942004971 | 0.9990328820116054   | 0.9966996699669967   | Referencia interna FOX; no es cross-scenario. |
| fox_to_harrison_zero_shot                             | FOX             | HARRISON      | FOX Fold 3                        | 0.9771607060981201 | 0.8368674225690865 | 0.9015890642764601 |                           |                        |                    | 797  | 6647 |                    | 0.0            | 0.346154           | 0.059829           | 0.9993               | 0.9327               | Comparativa previa.                           |
| experiment_5a_fox_to_wheeler_zero_shot                | FOX             | WHEELER       | FOX Fold 3                        | 0.9781090308615803 | 0.8981415076941991 | 0.9364211245940866 | 0.9781090308615803        | 0.9926848601517382     | 0.9853430446902257 | 981  | 4971 | 323.0              | 0.0            | 0.6538461538461539 | 0.9996907854050712 | 0.9998240881904539   | 0.9942936458975941   | Zero-shot puro con threshold FOX Fold 3.      |
| experiment_5a_diagnostic_wheeler_pre_attack_threshold | FOX             | WHEELER       | WHEELER pre-attack p99 diagnostic | 0.9704469483983795 | 0.8982644509558838 | 0.9329616072188643 | 0.9704469483983795        | 0.9928207451024799     | 0.9815063585885724 | 1335 | 4965 | 317.0              | 0.0            | 0.6538461538461539 | 0.9996907854050712 | 0.9998827254603025   | 0.9947563232572486   | Diagnostico, no resultado principal.          |

## Recall por fase zero-shot

| attack_phase         | ground_truth_relation_windows | detected_relation_windows | missed_relation_windows | recall             | mean_score          | max_score          |
| -------------------- | ----------------------------- | ------------------------- | ----------------------- | ------------------ | ------------------- | ------------------ |
| network_scans        | 34108                         | 34102                     | 6                       | 0.9998240881904539 | 11.912222928557053  | 12.591288566589355 |
| service_scans        | 6484                          | 6447                      | 37                      | 0.9942936458975941 | 11.917270349792535  | 13.284106254577637 |
| wpscan               | 3                             | 2                         | 1                       | 0.6666666666666666 | 2.609802762667338   | 3.667198657989502  |
| dirb                 | 52                            | 34                        | 18                      | 0.6538461538461539 | 3.49963908126721    | 5.460155963897705  |
| webshell             | 2                             | 2                         | 0                       | 1.0                | 3.3747775554656982  | 3.667198657989502  |
| cracking             | 3234                          | 3233                      | 1                       | 0.9996907854050712 | 11.744335985508094  | 13.05453872680664  |
| reverse_shell        | 0                             | 0                         | 0                       |                    |                     |                    |
| privilege_escalation | 0                             | 0                         | 0                       |                    |                     |                    |
| service_stop         | 0                             | 0                         | 0                       |                    |                     |                    |
| dnsteal              | 4648                          | 0                         | 4648                    | 0.0                | 0.04923004482387086 | 1.6561312675476074 |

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
    "mean": 0.04923004482387086,
    "median": 0.03901544772088528,
    "p50": 0.03901544772088528,
    "p75": 0.049094642512500286,
    "p90": 0.06507961228489877,
    "p95": 0.08847188465297219,
    "p99": 0.19104322522878597,
    "max": 1.6561312675476074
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
    "mean": 0.27479723041631066,
    "median": 0.14135564863681793,
    "p50": 0.14135564863681793,
    "p75": 0.30567651987075806,
    "p90": 0.7078379392623901,
    "p95": 1.0579404830932617,
    "p99": 2.021905374526979,
    "max": 4.2848591804504395
  },
  "validation": "DNSTEAL WHEELER ANALYSIS OK"
}
```

## Dirb

```json
{
  "phase": "dirb",
  "totalRelations": 52,
  "detectedZeroShot": 34,
  "detectedRecalibrated": 34,
  "recallZeroShot": 0.6538461538461539,
  "recallRecalibrated": 0.6538461538461539,
  "scoreStats": {
    "count": 52,
    "mean": 3.49963908126721,
    "median": 4.560821294784546,
    "p50": 4.560821294784546,
    "p75": 5.293204069137573,
    "p90": 5.3535796165466305,
    "p95": 5.3694055557250975,
    "p99": 5.42261227607727,
    "max": 5.460155963897705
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
    "mean": 0.4006875589340951,
    "median": 0.23968133330345154,
    "p50": 0.23968133330345154,
    "p75": 0.4785102605819702,
    "p90": 0.7604901432991028,
    "p95": 1.0408789873123165,
    "p99": 2.160096211433404,
    "max": 12.877321243286133
  },
  "validation": "DIRB WHEELER ANALYSIS OK"
}
```

## Feature/score shift

- Relation-windows WHEELER: 143171
- Devices WHEELER: 12780
- Services WHEELER: 27560
- Score medio WHEELER: 3.8856350069364587

## Warnings

- WHEELER no incluye labels.csv; se derivan fases y ventanas desde columnas label de los CSV raw.
