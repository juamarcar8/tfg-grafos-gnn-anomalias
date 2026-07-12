# Contenedor n8n y workflows de orquestación

Esta carpeta contiene la parte de orquestación del proyecto. Está diseñada para utilizarse junto a un contenedor Podman basado en la imagen oficial de n8n. La carpeta no contiene el programa n8n: conserva los workflows exportados y versionables que se importan en el contenedor.

Los workflows coordinan las operaciones expuestas por FastAPI. n8n no procesa directamente los CSV grandes, no entrena la GNN y no accede al sistema de archivos del contenedor GNN. Envía peticiones HTTP a FastAPI y recibe resúmenes JSON de cada operación.

La creación del contenedor, la importación de estos exports y la configuración segura de credenciales se documentan en [`../docs/despliegue_reproducible.md`](../docs/despliegue_reproducible.md).

## Papel del contenedor

| Elemento | Configuración de referencia |
|---|---|
| Nombre | `TFG-n8n` |
| Imagen | `docker.n8n.io/n8nio/n8n:2.20.9` |
| Puerto del contenedor | `5678` |
| Puerto local | `http://localhost:5678` |
| Red Podman | `tfg-net` |
| Persistencia | Volumen `n8n_data` montado en `/home/node/.n8n` |
| Workflows versionados | `tfg-n8n/workflows/` montado en `/files/workflows` como solo lectura |

La versión local observada durante el desarrollo fue n8n `2.20.9`. La etiqueta `latest` puede cambiar con el tiempo, por lo que la configuración reproducible de `deployment/compose.yaml` fija la versión de referencia.

## Conexión con los otros contenedores

Los tres contenedores pertenecen a la misma red Podman, denominada `tfg-net`. Podman proporciona resolución DNS por nombre de contenedor, por lo que n8n puede alcanzar la API mediante:

```text
http://TFG-gnn:8000
```

El flujo de comunicación es:

```text
Usuario -> TFG-n8n -> petición HTTP -> TFG-gnn/FastAPI
                                      -> Python/PyTorch Geometric
                                      -> TFG-neo4j mediante Bolt
```

n8n no necesita utilizar `localhost:8000` desde dentro del contenedor. Dentro de `TFG-n8n`, `localhost` identifica al propio n8n; por eso los workflows emplean el nombre DNS `TFG-gnn`.

La arquitectura final evita que los workflows actuales se conecten directamente a Neo4j. FastAPI centraliza las operaciones y el contenedor GNN se conecta a Neo4j mediante `bolt://TFG-neo4j:7687`.

## Creación mediante la configuración del repositorio

Desde la raíz del proyecto:

```powershell
Copy-Item .env.example .env
# Sustituir los marcadores de .env.

podman network inspect tfg-net *> $null
if ($LASTEXITCODE -ne 0) { podman network create tfg-net }

podman compose --env-file .env `
  -f deployment/compose.yaml up -d n8n
```

La configuración realiza estas operaciones:

- crea `TFG-n8n` sobre la red `tfg-net`;
- publica el puerto `5678`;
- persiste usuarios, credenciales y estado de n8n en `n8n_data`;
- monta los exports de `workflows/` en modo de solo lectura;
- recibe la clave de cifrado desde `.env`;
- configura la zona horaria local.

No se debe cambiar `N8N_ENCRYPTION_KEY` después de crear credenciales, porque n8n la utiliza para cifrarlas en su almacenamiento persistente.

## Primera configuración

1. Abrir `http://localhost:5678`.
2. Crear el usuario propietario de la instancia local.
3. Importar los seis JSON de `workflows/` desde la interfaz.
4. Comprobar que los nodos HTTP utilizan `http://TFG-gnn:8000`.
5. Mantener los workflows inactivos hasta revisar sus parámetros.
6. Si se desea enviar el resumen a Discord, añadir un nodo oficial después del workflow 04 y asignarle una credencial local.

También pueden importarse por línea de comandos:

```powershell
podman exec TFG-n8n n8n import:workflow `
  --separate `
  --input=/files/workflows
```

El volumen interno conserva la copia editable de los workflows importados. Los JSON de esta carpeta son la referencia versionada y deben volver a exportarse si se realizan cambios que se quieran conservar en Git.

## Workflows actuales

| Nº | Export | Función |
|---:|---|---|
| 00 | `Preparar Dataset FOX desde CSV Raw` | Normaliza los CSV y valida la separación de datos |
| 01 | `Importar ventanas temporales a Neo4j` | Carga el grafo temporal sin reset por defecto |
| 02 | `Entrenamiento y puntuacion modelo GNN` | Entrena, puntúa y evalúa `pyg_gnn_v2_netflow` desde los datos procesados |
| 03 | `Enriquecer Neo4j con scores GNN` | Importa explícitamente en Neo4j los scores del modelo principal |
| 04 | `Notificar anomalias GNN en Discord` | Genera el resumen sin enviar el mensaje ni incluir credenciales |
| 05 | `Generar reporte y vistas Neo4j` | Genera los informes y datos de análisis; Neo4j NVL se compila por separado |

Los nombres anteriores corresponden exactamente a los archivos de `workflows/`.

## Uso seguro

1. Importar manualmente los JSON de `workflows/` en una instancia local de n8n.
2. Configurar las credenciales desde n8n o variables de entorno; nunca editar el export para introducir secretos.
3. Revisar los parámetros de escritura antes de activar el workflow 01 o cualquier importación manual de puntuaciones.
4. No ejecutar el entrenamiento del workflow 02 sin una decisión explícita, porque es la operación más costosa.
5. No ejecutar el workflow 03 sobre una base que contenga scores que deban conservarse sin hacer antes una copia de seguridad.

Los exports se contrastaron con la instancia local `TFG-n8n` el 12 de julio de 2026. Esto no demuestra que otra instancia o un despliegue remoto esté sincronizado. Los workflows históricos se conservan en `workflows_legacy/` únicamente para trazabilidad. Todos los bloques de credenciales se eliminan de los JSON publicados y deben reasignarse en la instancia local.

## Extensión Neo4j→PyG

La validación Neo4j→PyG Fold 3 no está orquestada por estos seis workflows. Se reproduce mediante los endpoints `/gnn/neo4j-pyg-status`, `/gnn/train-from-neo4j` y `/gnn/infer-from-neo4j`, o mediante sus scripts Python. Sus scores originales no se importaron como activos.

## Comprobaciones y mantenimiento

```powershell
podman ps --filter name=TFG-n8n
podman logs --tail 100 TFG-n8n
Invoke-WebRequest -UseBasicParsing http://localhost:5678/healthz
```

Para detener el contenedor sin borrar su estado:

```powershell
podman stop TFG-n8n
```

No eliminar el volumen `n8n_data` si se quieren conservar usuarios, credenciales y workflows importados. En un despliegue remoto se debe usar HTTPS y activar cookies seguras; la configuración HTTP incluida está pensada únicamente para ejecución local.
