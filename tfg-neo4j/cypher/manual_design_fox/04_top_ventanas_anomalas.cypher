// 04 - Ventanas temporales con mas anomalias
// Read-only. Ayuda a localizar momentos de interes sin abrir el grafo completo.

MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE coalesce(r.isAnomaly, false) = true
OPTIONAL MATCH (w:TimeWindow {windowId: r.windowId})
RETURN
  r.windowId AS windowId,
  w.start AS windowStart,
  w.end AS windowEnd,
  coalesce(w.dominantAttackPhase, 'no_disponible') AS dominantAttackPhase,
  count(r) AS anomalousRelations,
  count(DISTINCT src.ip) AS uniqueSources,
  count(DISTINCT svc.id) AS uniqueServices,
  sum(coalesce(r.totalBytes, 0)) AS anomalousBytes,
  max(r.anomalyScore) AS maxScore,
  avg(r.anomalyScore) AS meanScore
ORDER BY anomalousRelations DESC, maxScore DESC
LIMIT 50;

