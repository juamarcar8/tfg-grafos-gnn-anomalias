# Auditoría del pipeline original Python/CSV -> PyG

## Alcance

Se revisó `scripts/gnn/train_score_evaluate_netflow.py` para documentar cómo se construyó el Fold 3 original de `pyg_gnn_v2_netflow` y qué debe reproducir la prueba operativa `Neo4j -> PyG`.

## Fuente de datos

- Tráfico/modelo: `data/processed/fox/netflow_fox.csv`.
- Validación: `data/processed/fox/validacion_fox.csv`.
- `netflow_fox.csv` contiene tráfico y estructura temporal.
- `validacion_fox.csv` se usa solo para limpieza del train, evaluación y reporting.

## Construcción de relation-windows

El script agrupa por:

- `window_id`
- `window_start`
- `window_end`
- `src_ip`
- `dst_ip`
- `dst_port`
- `protocol`
- `serviceId = dst_ip:dst_port/protocol`

Para cada relation-window agrega:

- `flows`
- `total_bytes`
- `total_packets`
- `bytes_src_to_dst`
- `bytes_dst_to_src`
- `packets_src_to_dst`
- `packets_dst_to_src`
- `duration_sec`
- `avg_bytes_per_flow`
- `avg_packets_per_flow`
- flags `source_tcp_complete`, `source_tcp_nocomplete`, `source_udp_complete`
- `first_seen`
- `last_seen`

Después calcula priors temporales solo desde tráfico observado:

- `relation_frequency_prior`
- `src_fanout_prior`
- `dst_service_indegree_prior`
- `is_relation_first_seen`

## Features de nodos

`NODE_FEATURE_COLUMNS`:

- `is_device`
- `is_service`
- `log_train_bytes_out`
- `log_train_packets_out`
- `log_train_flows_out`
- `log_train_service_fanout`
- `log_train_bytes_in`
- `log_train_packets_in`
- `log_train_flows_in`
- `log_train_source_indegree`

Estas features se calculan desde las aristas limpias de entrenamiento.

## Features de aristas

`EDGE_FEATURE_COLUMNS`:

- `log_total_bytes`
- `log_total_packets`
- `flows`
- `duration_sec`
- `avg_bytes_per_flow`
- `avg_packets_per_flow`
- `dst_port_log`
- `proto_tcp`
- `proto_udp`
- `source_tcp_complete`
- `source_tcp_nocomplete`
- `source_udp_complete`
- `relation_frequency_prior`
- `src_fanout_prior`
- `dst_service_indegree_prior`
- `is_relation_first_seen`

No se usan labels, roles, network, fases, attacker/malicious, scope ni contexto empresarial como features.

## Grafo PyTorch Geometric

- Usa `torch_geometric.data.Data`.
- Construye `x` con features de nodos.
- Construye `edge_index` con aristas de entrenamiento limpias y su inversa para message passing.
- Construye `edge_attr` con features de aristas normalizadas.
- El encoder es `EdgeAwareGraphAutoencoder`.
- La capa preferida es `GINEConv`.
- `edge_attr` participa en message passing cuando está disponible `GINEConv`.

## Separación Fold 3

- Train: `2022-01-15T00:00:00` -> `2022-01-17T09:04:45`.
- Test: `2022-01-17T09:04:46` -> `2022-01-19T23:59:59`.
- Se excluye del train cualquier relation-window donde aparezca `192.168.130.77`.
- Se excluye del train cualquier relation-window marcada como anómala en ground truth.
- No se excluye la IP atacante del test.

## Normalización y threshold

- Las features de nodos se estandarizan con media/desviación.
- Las features de aristas se escalan con estadísticas calculadas solo sobre train.
- El threshold activo es no supervisado: percentil 99 del error de reconstrucción en train.
- Las etiquetas se usan para evaluación posterior, no para seleccionar el threshold activo.

## Evaluación

Unidad principal:

- `validationJoinKey = window_id|src_ip|dst_ip|dst_port|protocol`

El ground truth se cruza después de inferir. Si una relation-window contiene algún flujo malicioso o attacker-related, queda marcada como anomalía para evaluación.

## Riesgos de paridad Neo4j

Neo4j almacena relation-windows ya agregadas. Si no conserva exactamente alguna estadística usada por el pipeline original, especialmente medias por flujo, la paridad puede mostrar pequeñas diferencias. Esas diferencias deben documentarse antes de usar Neo4j como fuente operativa de entrenamiento.

## Conclusión

La prueba `Neo4j -> PyG` debe reproducir las mismas columnas de tráfico/estructura, las mismas claves temporales, la misma limpieza de train, la misma arquitectura GNN y el mismo threshold no supervisado, cambiando únicamente la fuente: de CSV procesado a lectura read-only desde Neo4j.
