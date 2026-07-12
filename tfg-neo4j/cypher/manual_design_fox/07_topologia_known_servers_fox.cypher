// 07 - Topologia agregada de activos/servicios conocidos o empresariales
// Read-only. No dibuja los 11.370 Device: prioriza activos clasificados y servicios recurrentes.

MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE
  coalesce(src.isEnterpriseAsset, false) = true
  OR 'EnterpriseAsset' IN labels(src)
  OR coalesce(svc.isEnterpriseService, false) = true
  OR 'EnterpriseServiceEndpoint' IN labels(svc)
WITH
  src,
  svc,
  count(r) AS windows,
  sum(coalesce(r.totalBytes, 0)) AS totalBytes,
  sum(coalesce(r.flows, 0)) AS flows,
  sum(CASE WHEN coalesce(r.isAnomaly, false) THEN 1 ELSE 0 END) AS anomalyCount,
  max(r.anomalyScore) AS maxScore
WHERE totalBytes > 0 OR anomalyCount > 0
RETURN
  src.ip AS srcIp,
  coalesce(src.role, 'no_disponible') AS srcRole,
  svc.id AS serviceId,
  svc.ip AS serviceIp,
  svc.port AS port,
  svc.proto AS proto,
  windows,
  totalBytes,
  flows,
  anomalyCount,
  maxScore
ORDER BY anomalyCount DESC, totalBytes DESC
LIMIT 120;

