// 03 - Servicios mas afectados por relaciones anomalas
// Read-only. Muestra servicios internos/externos mas recurrentes en scores anomalos.

MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE coalesce(r.isAnomaly, false) = true
RETURN
  svc.id AS serviceId,
  svc.ip AS serviceIp,
  svc.port AS port,
  svc.proto AS proto,
  count(r) AS anomalousRelations,
  count(DISTINCT src.ip) AS uniqueSources,
  sum(coalesce(r.totalBytes, 0)) AS anomalousBytes,
  sum(coalesce(r.flows, 0)) AS flows,
  max(r.anomalyScore) AS maxScore,
  avg(r.anomalyScore) AS meanScore
ORDER BY anomalousRelations DESC, maxScore DESC
LIMIT 50;

