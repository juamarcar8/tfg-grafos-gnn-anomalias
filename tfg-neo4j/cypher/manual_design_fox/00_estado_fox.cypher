// 00 - Estado general FOX en Neo4j
// Consulta read-only. No modifica el grafo.

MATCH (d:Device)
WITH count(d) AS devices
MATCH (s:Service)
WITH devices, count(s) AS services
MATCH (w:TimeWindow)
WITH devices, services, count(w) AS windows
MATCH ()-[r:OBSERVED_IN_WINDOW]->()
RETURN
  devices,
  services,
  windows AS timeWindows,
  count(r) AS observedInWindow,
  sum(CASE WHEN r.anomalyScore IS NOT NULL THEN 1 ELSE 0 END) AS scoredRelationships,
  sum(CASE WHEN coalesce(r.isAnomaly, false) THEN 1 ELSE 0 END) AS anomalousRelationships,
  max(r.anomalyScore) AS maxAnomalyScore,
  avg(r.anomalyScore) AS meanAnomalyScore;

