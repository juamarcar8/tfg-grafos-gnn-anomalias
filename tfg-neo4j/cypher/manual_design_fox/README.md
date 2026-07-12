# Consultas de demostración FOX

Esta carpeta reúne consultas Cypher para revisar manualmente el grafo del escenario FOX en Neo4j Browser.

| Archivo | Propósito |
|---|---|
| `00_estado_fox.cypher` | Conteos y estado general del grafo |
| `01_top_scores.cypher` | Relaciones con mayor puntuación de anomalía |
| `02_top_ips_anomalas.cypher` | IPs con más relaciones anómalas |
| `03_top_servicios_anomalos.cypher` | Servicios más afectados |
| `04_top_ventanas_anomalas.cypher` | Ventanas temporales destacadas |
| `05_subgrafo_ventana_anomala.cypher` | Subgrafo de una ventana seleccionada |
| `06_subgrafo_ip_sospechosa.cypher` | Subgrafo de una IP seleccionada |
| `07_topologia_known_servers_fox.cypher` | Topología de los activos conocidos de FOX |
| `08_propuesta_anomaly_case.cypher` | Propuesta comentada para una capa `AnomalyCase`; no se ejecuta por defecto |

Los archivos 00-07 son consultas de lectura. Algunos contienen parámetros de ejemplo del dataset público FOX que deben revisarse antes de ejecutarlos sobre otra base. Ninguna de estas consultas participa en el entrenamiento de la GNN.
