# Experimento 4 - Generalizacion cross-scenario FOX -> HARRISON

## Objetivo

Evaluar si `pyg_gnn_v2_netflow`, entrenado en FOX Fold 3, aprende patrones transferibles a HARRISON sin entrenar ni ajustar pesos con HARRISON.

## Diseno

Este experimento no es un fold temporal dentro de FOX. Es una prueba de transferencia entre escenarios. Se preparan los CSV raw de HARRISON, se construye un grafo temporal en memoria y se aplica el modelo FOX Fold 3.

- 4A zero-shot: threshold FOX Fold 3.
- 4B recalibrado: mismo modelo, threshold p99 calculado con scores pre-ataque HARRISON. Es diagnostico, no resultado principal.

## Comparacion principal

| Experimento    | Train scenario | Test scenario | Threshold source        | Precision          | Recall             | F1                 | PR-AUC             | ROC-AUC            | FP  | FN   | dnsteal recall | dirb recall         | scans recall       | cracking recall     | interpretacion                             |
| -------------- | -------------- | ------------- | ----------------------- | ------------------ | ------------------ | ------------------ | ------------------ | ------------------ | --- | ---- | -------------- | ------------------- | ------------------ | ------------------- | ------------------------------------------ |
| FOX Fold 3     | FOX            | FOX           | FOX Fold 3 train p99    | 0.982197069075372  | 0.9946861003567904 | 0.9884021347615365 | 0.9984672689844387 | 0.9983474159994883 | 475 | 140  | 0.0            | 0.5609756097560976  | 0.9978             | 0.9884              | Referencia temporal dentro de FOX          |
| 4A zero-shot   | FOX            | HARRISON      | FOX Fold 3              | 0.9771607060981201 | 0.8368674225690865 | 0.9015890642764601 | 0.8936399093592049 | 0.8554514790004103 | 797 | 6647 | 0.0            | 0.34615384615384615 | 0.965995265387479  | 0.05982905982905983 | Transferencia pura de threshold FOX        |
| 4B recalibrado | FOX            | HARRISON      | HARRISON pre-ataque p99 | 0.9728981827518329 | 0.8369655917145241 | 0.8998271745009828 | 0.8936399093592049 | 0.8554514790004103 | 950 | 6643 | 0.0            | 0.34615384615384615 | 0.9660101992305542 | 0.06837606837606838 | Diagnostico con calibracion no supervisada |

## Resultado zero-shot

- Precision: 0.9771607060981201
- Recall: 0.8368674225690865
- F1: 0.9015890642764601
- PR-AUC: 0.8936399093592049
- ROC-AUC: 0.8554514790004103
- TP/FP/TN/FN: 34099 / 797 / 81442 / 6647

## Resultado recalibrado

- Precision: 0.9728981827518329
- Recall: 0.8369655917145241
- F1: 0.8998271745009828
- PR-AUC: 0.8936399093592049
- ROC-AUC: 0.8554514790004103
- TP/FP/TN/FN: 34103 / 950 / 81289 / 6643

## Recall por fase zero-shot

| attack_phase         | ground_truth_relation_windows | detected_relation_windows | missed_relation_windows | recall              | mean_score          | max_score          |
| -------------------- | ----------------------------- | ------------------------- | ----------------------- | ------------------- | ------------------- | ------------------ |
| network_scans        | 33481                         | 33457                     | 24                      | 0.9992831755323915  | 13.00335821192276   | 13.963458061218262 |
| service_scans        | 639                           | 596                       | 43                      | 0.9327073552425665  | 12.008229790748052  | 14.090112686157227 |
| wpscan               | 6                             | 1                         | 5                       | 0.16666666666666666 | 1.1088514191408951  | 3.3411061763763428 |
| dirb                 | 78                            | 27                        | 51                      | 0.34615384615384615 | 1.5948077504260418  | 4.123445987701416  |
| webshell             | 3                             | 0                         | 3                       | 0.0                 | 1.0711496137082577  | 2.126075506210327  |
| cracking             | 117                           | 7                         | 110                     | 0.05982905982905983 | 1.01713068334338    | 11.552674293518066 |
| reverse_shell        | 3                             | 2                         | 1                       | 0.6666666666666666  | 7.433115220318238   | 11.34779167175293  |
| privilege_escalation | 3                             | 0                         | 3                       | 0.0                 | 0.08936129758755366 | 0.1584533452987671 |
| service_stop         | 0                             | 0                         | 0                       |                     |                     |                    |
| dnsteal              | 6186                          | 0                         | 6186                    | 0.0                 | 0.0500974389545275  | 1.649863362312317  |

## Dnsteal en HARRISON

{
  "phase": "dnsteal",
  "totalRelations": 6186,
  "detectedZeroShot": 0,
  "detectedRecalibrated": 0,
  "recallZeroShot": 0.0,
  "recallRecalibrated": 0.0,
  "scoreStats": {
    "count": 6186,
    "mean": 0.0500974389545275,
    "median": 0.045031480491161346,
    "p50": 0.045031480491161346,
    "p75": 0.050958276726305485,
    "p90": 0.061092715710401535,
    "p95": 0.07847641222178936,
    "p99": 0.1719702690839767,
    "max": 1.649863362312317
  },
  "topPatterns": [
    {
      "src_ip": "172.28.255.254",
      "dst_ip": "172.28.192.242",
      "dst_port": 53,
      "protocol": "udp",
      "relations": 6186,
      "total_bytes": 9205758,
      "total_packets": 46216
    }
  ],
  "benignComparison": {
    "count": 18264,
    "mean": 0.1815159151417685,
    "median": 0.1066908948123455,
    "p50": 0.1066908948123455,
    "p75": 0.17615515366196632,
    "p90": 0.4088385552167893,
    "p95": 0.6158137351274487,
    "p99": 1.5731359982490503,
    "max": 4.459212779998779
  },
  "validation": "DNSTEAL HARRISON ANALYSIS OK"
}

## Dirb en HARRISON

{
  "phase": "dirb",
  "totalRelations": 78,
  "detectedZeroShot": 27,
  "detectedRecalibrated": 27,
  "recallZeroShot": 0.34615384615384615,
  "recallRecalibrated": 0.34615384615384615,
  "scoreStats": {
    "count": 78,
    "mean": 1.5948077504260418,
    "median": 0.5771282613277435,
    "p50": 0.5771282613277435,
    "p75": 4.017459273338318,
    "p90": 4.070014619827271,
    "p95": 4.086038064956665,
    "p99": 4.121933636665344,
    "max": 4.123445987701416
  },
  "topPatterns": [
    {
      "src_ip": "10.237.1.238",
      "dst_ip": "192.168.131.215",
      "dst_port": 443,
      "protocol": "tcp",
      "relations": 27,
      "total_bytes": 506793292,
      "total_packets": 1827751
    },
    {
      "src_ip": "172.28.255.254",
      "dst_ip": "172.28.192.242",
      "dst_port": 53,
      "protocol": "udp",
      "relations": 27,
      "total_bytes": 42735,
      "total_packets": 210
    },
    {
      "src_ip": "10.237.1.238",
      "dst_ip": "10.237.0.166",
      "dst_port": 443,
      "protocol": "tcp",
      "relations": 18,
      "total_bytes": 1199534,
      "total_packets": 3685
    },
    {
      "src_ip": "10.237.1.238",
      "dst_ip": "192.168.131.215",
      "dst_port": 80,
      "protocol": "tcp",
      "relations": 3,
      "total_bytes": 221732,
      "total_packets": 532
    },
    {
      "src_ip": "10.237.1.238",
      "dst_ip": "10.237.0.166",
      "dst_port": 80,
      "protocol": "tcp",
      "relations": 2,
      "total_bytes": 3592,
      "total_packets": 42
    },
    {
      "src_ip": "172.28.192.242",
      "dst_ip": "172.28.192.2",
      "dst_port": 67,
      "protocol": "udp",
      "relations": 1,
      "total_bytes": 917,
      "total_packets": 3
    }
  ],
  "benignComparison": {
    "count": 41608,
    "mean": 0.390291122998899,
    "median": 0.22961321473121643,
    "p50": 0.22961321473121643,
    "p75": 0.4496643990278244,
    "p90": 0.7226184904575352,
    "p95": 1.097126871347428,
    "p99": 2.1676691174507146,
    "max": 12.529598236083984
  },
  "validation": "DIRB HARRISON ANALYSIS OK"
}

## Feature shift / score shift

- HARRISON relation-windows: 122985
- HARRISON devices: 19550
- HARRISON services: 37181
- HARRISON windows: 7150
- Score shift: {
  "harrisonScoreStats": {
    "count": 122985,
    "mean": 3.8254090925668236,
    "median": 0.2793865501880646,
    "p50": 0.2793865501880646,
    "p75": 12.899629592895508,
    "p90": 13.052015686035157,
    "p95": 13.086776542663575,
    "p99": 13.131662635803222,
    "max": 14.090112686157227
  },
  "harrisonAnomalyScoreStats": {
    "count": 122985,
    "mean": 1.6135520046257903,
    "median": 0.11784484148307094,
    "p50": 0.11784484148307094,
    "p75": 5.44104504508837,
    "p90": 5.505321278064432,
    "p95": 5.519983356952748,
    "p99": 5.538916245909914,
    "max": 5.943189086450661
  },
  "foxFold3ScoreStats": {
    "count": 61789,
    "mean": 5.7409520825438465,
    "median": 0.7140827178955078,
    "p50": 0.7140827178955078,
    "p75": 12.922323226928713,
    "p90": 13.012669372558594,
    "p95": 13.211308860778809,
    "p99": 13.766693115234375,
    "max": 14.135178565979004
  },
  "validation": "SCORE SHIFT SUMMARY OK",
  "foxFold3AnomalyScoreStats": {
    "count": 61789,
    "mean": 2.421515888545824,
    "median": 0.3011978888271361,
    "p50": 0.3011978888271361,
    "p75": 5.45059609643478,
    "p90": 5.488703822116179,
    "p95": 5.572489345824073,
    "p99": 5.806748712053866,
    "max": 5.962174739104193
  }
}

## Conclusiones

La comparacion permite separar dos efectos: transferencia de pesos del modelo y calibracion del threshold. Si el zero-shot cae respecto a FOX Fold 3 pero el recalibrado mejora, la arquitectura aprende patrones utiles, pero el umbral no transfiere perfectamente. Si ambos caen, HARRISON presenta shift fuerte de topologia/trafico o ataques menos visibles con las features actuales.

## Warnings

- El contexto pre-ataque HARRISON contiene 6427 relation-windows con ground truth anomalo; se mantiene por ser inferencia/threshold no supervisado.
