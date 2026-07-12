// 06 - Subgrafo pequeno de una IP sospechosa
// Read-only. Cambia srcIp por una IP obtenida en 02_top_ips_anomalas.cypher.

:param srcIp => '192.168.130.77';

MATCH p = (src:Device {ip: $srcIp})-[r:OBSERVED_IN_WINDOW]->(svc:Service)
WHERE r.anomalyScore IS NOT NULL
RETURN p
ORDER BY r.anomalyScore DESC
LIMIT 80;

