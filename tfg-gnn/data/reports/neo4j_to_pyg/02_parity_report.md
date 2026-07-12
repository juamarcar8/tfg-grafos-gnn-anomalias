# Paridad Neo4j -> PyG frente a CSV/Python

- Validación: `NEO4J PYG PARITY OK`
- Estado de paridad: `ok`
- Generado: `2026-07-01T14:04:29.394219+00:00`

## Conteos

| Split | Neo4j rows | CSV rows | Neo4j windows | CSV windows |
|---|---:|---:|---:|---:|
| full | 101093 | 101093 | 6864 | 6864 |
| train | 35732 | 35732 | 3425 | 3425 |
| test | 61789 | 61789 | 3450 | 3450 |

## Claves

- `full.validationJoinKey`: leftOnly=0, rightOnly=0, intersection=101093
- `full.relationKey`: leftOnly=0, rightOnly=0, intersection=101093
- `train.validationJoinKey`: leftOnly=0, rightOnly=0, intersection=35732
- `test.validationJoinKey`: leftOnly=0, rightOnly=0, intersection=61789

## Diferencias numéricas principales

| Columna | Filas comparadas | Max abs diff | Filas distintas |
|---|---:|---:|---:|
| avg_bytes_per_flow | 101093 | 0.0 | 0 |
| avg_packets_per_flow | 101093 | 0.0 | 0 |
| bytes_dst_to_src | 101093 | 0.0 | 0 |
| bytes_src_to_dst | 101093 | 0.0 | 0 |
| dst_service_indegree_prior | 101093 | 0.0 | 0 |
| duration_sec | 101093 | 0.0 | 0 |
| flows | 101093 | 0.0 | 0 |
| is_relation_first_seen | 101093 | 0.0 | 0 |
| packets_dst_to_src | 101093 | 0.0 | 0 |
| packets_src_to_dst | 101093 | 0.0 | 0 |
| relation_frequency_prior | 101093 | 0.0 | 0 |
| source_tcp_complete | 101093 | 0.0 | 0 |
| source_tcp_nocomplete | 101093 | 0.0 | 0 |
| source_udp_complete | 101093 | 0.0 | 0 |
| src_fanout_prior | 101093 | 0.0 | 0 |
| total_bytes | 101093 | 0.0 | 0 |
| total_packets | 101093 | 0.0 | 0 |

## Features

- Features seguras auditadas: `log_total_bytes, log_total_packets, flows, duration_sec, avg_bytes_per_flow, avg_packets_per_flow, dst_port_log, proto_tcp, proto_udp, source_tcp_complete, source_tcp_nocomplete, source_udp_complete, relation_frequency_prior, src_fanout_prior, dst_service_indegree_prior, is_relation_first_seen`
- Features prohibidas detectadas: `[]`

La comparación no escribe en Neo4j y no usa ground truth como feature.
