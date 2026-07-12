// 01 - Top relaciones con mayor score GNN
// Read-only. Devuelve tabla legible para seleccionar ventanas/IPs interesantes.

MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE r.anomalyScore IS NOT NULL
RETURN
  src.ip AS srcIp,
  svc.id AS serviceId,
  r.windowId AS windowId,
  r.anomalyScore AS anomalyScore,
  r.reconstructionError AS reconstructionError,
  r.anomalyThreshold AS anomalyThreshold,
  r.totalBytes AS totalBytes,
  r.totalPackets AS totalPackets,
  r.flows AS flows,
  r.gnnModelType AS modelType,
  r.gnnModelRunId AS modelRunId
ORDER BY anomalyScore DESC
LIMIT 50;

