// 02 - IPs origen con mas relaciones anomalas
// Read-only. Sirve para explicar IPs sospechosas priorizadas por score y recurrencia.

MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE coalesce(r.isAnomaly, false) = true
RETURN
  src.ip AS srcIp,
  coalesce(src.role, src.srcRole, 'no_disponible') AS role,
  coalesce(src.network, src.networkZone, 'no_disponible') AS network,
  count(r) AS anomalousRelations,
  count(DISTINCT svc.id) AS affectedServices,
  sum(coalesce(r.totalBytes, 0)) AS anomalousBytes,
  sum(coalesce(r.flows, 0)) AS flows,
  max(r.anomalyScore) AS maxScore,
  avg(r.anomalyScore) AS meanScore
ORDER BY anomalousRelations DESC, maxScore DESC
LIMIT 50;

