// 08 - Borrador de diseno para AnomalyCase
// NO EJECUTAR como importacion directa. Es una propuesta comentada.
// Objetivo: crear casos analiticos idempotentes solo cuando se quiera materializar explicabilidad.
//
// Reglas:
// - MERGE solo para (:AnomalyCase {id})
// - MATCH para Device, Service y TimeWindow existentes
// - No crear Device, Service, TimeWindow ni OBSERVED_IN_WINDOW
// - IDs deterministas: case_<windowId>_<srcIp normalizada>_<serviceId normalizado>
//
// Ejemplo orientativo:
//
// MATCH (src:Device)-[r:OBSERVED_IN_WINDOW]->(svc:Service)
// WHERE coalesce(r.isAnomaly, false) = true
// WITH src, r, svc
// ORDER BY r.anomalyScore DESC
// LIMIT 50
// WITH
//   'case_' +
//   replace(r.windowId, '.', '_') + '_' +
//   replace(src.ip, '.', '_') + '_' +
//   replace(replace(svc.id, '.', '_'), ':', '_') AS caseId,
//   src, r, svc
// MATCH (w:TimeWindow {windowId: r.windowId})
// MERGE (c:AnomalyCase {id: caseId})
// SET c.updatedAt = datetime(),
//     c.srcIp = src.ip,
//     c.serviceId = svc.id,
//     c.windowId = r.windowId,
//     c.anomalyScore = r.anomalyScore,
//     c.modelType = r.gnnModelType
// MERGE (c)-[:INVOLVES_DEVICE]->(src)
// MERGE (c)-[:INVOLVES_SERVICE]->(svc)
// MERGE (c)-[:OCCURS_IN_WINDOW]->(w);

