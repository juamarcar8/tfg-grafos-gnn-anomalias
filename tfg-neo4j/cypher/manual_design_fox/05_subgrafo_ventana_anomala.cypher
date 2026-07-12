// 05 - Subgrafo pequeno de una ventana anomalamente relevante
// Read-only. Cambia el parametro windowId por una ventana obtenida en 04_top_ventanas_anomalas.cypher.

:param windowId => 'fox_20220118_120000';

MATCH p = (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE r.windowId = $windowId
  AND coalesce(r.isAnomaly, false) = true
RETURN p
ORDER BY r.anomalyScore DESC
LIMIT 80;

