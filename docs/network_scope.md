# Clasificación de red y topología explicativa

## Propósito

La capa de clasificación distingue activos protegidos, activos conocidos del escenario, direcciones externas y endpoints especiales. Se utiliza para consultas, informes y visualización. No forma parte de las variables de entrenamiento de la GNN.

## Configuración

| Archivo | Función |
|---|---|
| `tfg-gnn/configs/network_scope.yaml` | Reglas activas y referencia al contexto empresarial |
| `tfg-gnn/configs/network_scope.example.yaml` | Plantilla genérica para adaptar otro escenario |
| `tfg-gnn/configs/entorno_empresa.yaml` | Zonas y activos conocidos del escenario FOX |

La plantilla genérica se conserva para reutilizar el código sin incorporar automáticamente las IPs o nombres de FOX.

## Clasificaciones principales

Dispositivos:

- `protected_enterprise_asset`: activo protegido de la red analizada;
- `known_scenario_asset`: activo conocido del escenario de laboratorio;
- `external_observed_endpoint`: dirección externa observada;
- `special_endpoint`: multicast, broadcast u otra dirección especial;
- `private_observed` y `unknown_observed`: observaciones sin evidencia suficiente para tratarlas como inventario.

Servicios:

- `enterprise_service_endpoint_observed`;
- `external_service_endpoint`;
- `special_service_endpoint`;
- `unknown_service_endpoint`;
- `candidateEnterpriseService`: candidato por recurrencia y estructura del tráfico;
- `scannedPortEndpoint`: endpoint compatible con actividad de escaneo.

Observar un puerto no demuestra que exista un servicio legítimo. Los puertos comunes y la recurrencia son pistas para la explicación, no ground truth ni variables del modelo.

## Implementación

```text
tfg-gnn/scripts/common/network_scope.py
tfg-gnn/scripts/neo4j/enrich_network_scope.py
tfg-gnn/scripts/neo4j/build_network_topology.py
```

Endpoints disponibles:

```text
POST /neo4j/enrich-network-scope
POST /neo4j/build-network-topology
```

Estos endpoints no forman parte de los seis workflows actuales, pero pueden ejecutarse explícitamente para enriquecer una base destinada a análisis o demostración.

## Representación en Neo4j

La capa puede añadir etiquetas secundarias como:

```text
EnterpriseAsset, ProtectedEnterpriseAsset, KnownScenarioAsset
ExternalEndpoint, ExternalObservedEndpoint, SpecialEndpoint
CandidateEnterpriseService, ScannedPortEndpoint
```

También puede construir nodos `NetworkZone`, un `TopologySummary` y relaciones analíticas entre zonas. No crea ni sustituye los nodos base `Device`, `Service`, `TimeWindow` ni las relaciones `OBSERVED_IN_WINDOW`.

## Regla metodológica

`scope`, `assetScope`, `serviceScope`, `networkZone`, roles y nombres de activos son contexto posterior. Pueden ayudar a interpretar una puntuación, pero nunca se incorporan a `x`, `edge_attr`, al entrenamiento o a la selección del umbral.
