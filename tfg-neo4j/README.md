# Contenedor Neo4j y persistencia del grafo

Esta carpeta contiene la parte de persistencia y consulta del proyecto. Está diseñada para utilizarse junto a un contenedor Podman basado en Neo4j Community. La carpeta no contiene el ejecutable ni los datos de la base: conserva las restricciones, índices y consultas Cypher que se montan o ejecutan sobre el contenedor.

La configuración del contenedor, los volúmenes persistentes y la carga inicial se documentan en [`../docs/despliegue_reproducible.md`](../docs/despliegue_reproducible.md).

## Papel del contenedor

| Elemento | Configuración de referencia |
|---|---|
| Nombre | `TFG-neo4j` |
| Imagen | `docker.io/library/neo4j:5-community` |
| Versión observada | Neo4j `5.26.26` Community |
| Interfaz web | `http://localhost:7474/browser` |
| Protocolo Bolt local | `bolt://localhost:7687` |
| Protocolo Bolt interno | `bolt://TFG-neo4j:7687` |
| Red Podman | `tfg-net` |

Neo4j almacena el grafo temporal, permite ejecutar consultas y proporciona una base para los informes y visualizaciones. No entrena ni ejecuta internamente la GNN. El entrenamiento y la inferencia pertenecen al contenedor `TFG-gnn` y se realizan con PyTorch Geometric.

## Persistencia y montajes

La configuración de `deployment/compose.yaml` utiliza volúmenes con nombre:

| Volumen | Montaje | Contenido |
|---|---|---|
| `neo4j_data` | `/data` | Base de datos persistente |
| `neo4j_logs` | `/logs` | Logs del servicio |
| `neo4j_import` | `/var/lib/neo4j/import` | Área controlada de importación |
| `neo4j_plugins` | `/plugins` | Plugins locales, si fueran necesarios |

Además, `tfg-neo4j/cypher/` se monta como `/workspace/cypher` en modo de solo lectura. Esto permite aplicar restricciones y ejecutar consultas sin copiar credenciales ni modificar los ficheros versionados.

Los datos de `/data` no se suben a GitHub. La base se reconstruye a partir de los CSV procesados y los scripts de importación.

## Conexión con los otros contenedores

Los tres servicios comparten la red `tfg-net`. FastAPI utiliza estas variables dentro de `TFG-gnn`:

```text
NEO4J_URI=bolt://TFG-neo4j:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=<credencial local>
```

La comunicación principal es:

```text
TFG-n8n -> HTTP -> TFG-gnn/FastAPI -> Bolt -> TFG-neo4j
```

El puerto `7474` se publica para usar Neo4j Browser desde el equipo anfitrión. El puerto `7687` se publica para diagnóstico local, aunque los contenedores se comunican por el nombre `TFG-neo4j` dentro de `tfg-net`.

Neo4j NVL no abre una conexión desde el navegador hacia la base de datos. Los scripts Python consultan Neo4j, exportan JSON sin credenciales y el frontend NVL consume esos ficheros estáticos.

## Creación mediante la configuración del repositorio

Desde la raíz del proyecto:

```powershell
Copy-Item .env.example .env
# Sustituir la contraseña de Neo4j en .env.

podman network inspect tfg-net *> $null
if ($LASTEXITCODE -ne 0) { podman network create tfg-net }

podman compose --env-file .env `
  -f deployment/compose.yaml up -d neo4j
```

La configuración:

- crea `TFG-neo4j` en `tfg-net`;
- publica los puertos `7474` y `7687`;
- configura la autenticación desde `.env`;
- asigna memoria inicial, memoria máxima y caché de páginas;
- monta los volúmenes persistentes;
- monta las consultas Cypher como solo lectura;
- incorpora una comprobación de salud mediante `cypher-shell`.

## Inicialización

Esperar a que Neo4j esté disponible y aplicar las restricciones:

```powershell
podman logs --tail 100 TFG-neo4j

podman exec TFG-neo4j bash -lc `
  'cypher-shell -u neo4j -p "$NEO4J_PASSWORD" -f /workspace/cypher/00_constraints.cypher'
```

`00_constraints.cypher` usa `IF NOT EXISTS`, por lo que puede ejecutarse de nuevo sin duplicar restricciones.

El grafo base se importa a través de FastAPI, no copiando manualmente ficheros en `/data`:

```text
POST http://localhost:8000/neo4j/import-netflow-windows
```

La opción `resetDatabase` es `false` por defecto. No debe activarse salvo en una reproducción desechable y después de confirmar que se puede eliminar el contenido existente.

## Modelo principal

Neo4j actúa como repositorio operativo y capa de consulta. El entrenamiento y la inferencia de la GNN se realizan fuera de Neo4j con PyTorch Geometric.

El modelo de datos principal es:

```text
(:Device)-[:OBSERVED_IN_WINDOW]->(:Service)
                  |
                  +-- windowId -> (:TimeWindow)
```

Cada relación `OBSERVED_IN_WINDOW` representa una comunicación agregada dentro de una ventana temporal. Sus propiedades de tráfico pueden extraerse para PyTorch Geometric. Las etiquetas de validación, fases, roles y contexto empresarial no se usan como características del modelo.

## Contenido

- `cypher/00_constraints.cypher`: restricciones e índices básicos.
- `cypher/manual_design_fox/`: consultas de estado, rankings y subgrafos para el escenario FOX.

Los exports o volcados locales de la base de datos no se versionan. Las credenciales se obtienen del entorno y no deben escribirse en consultas ni documentación.

Las consultas de `manual_design_fox/` son herramientas de análisis y explicación. Sus etiquetas, roles y datos de contexto no forman parte de las características usadas para entrenar el modelo.

## Comprobaciones y mantenimiento

```powershell
podman ps --filter name=TFG-neo4j
podman logs --tail 100 TFG-neo4j
Invoke-WebRequest -UseBasicParsing http://localhost:7474
```

Desde Neo4j Browser puede comprobarse el estado básico con:

```cypher
MATCH (d:Device) RETURN count(d) AS devices;
MATCH (s:Service) RETURN count(s) AS services;
MATCH (w:TimeWindow) RETURN count(w) AS windows;
MATCH ()-[r:OBSERVED_IN_WINDOW]->() RETURN count(r) AS relations;
```

Detener el contenedor no elimina los volúmenes:

```powershell
podman stop TFG-neo4j
```

No eliminar `neo4j_data` ni usar `podman compose down -v` si se quiere conservar el grafo. Antes de una operación destructiva debe generarse una copia de seguridad coherente con Neo4j detenido o mediante sus herramientas oficiales.
