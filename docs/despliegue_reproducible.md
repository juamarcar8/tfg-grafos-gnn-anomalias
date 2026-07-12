# Despliegue reproducible de la solución completa

## 1. Propósito y alcance

Este documento permite desplegar y reproducir la solución desarrollada en el TFG a partir de un clon limpio del repositorio. Cubre los tres módulos del monorepo, sus contenedores Podman, los datos externos necesarios, la API FastAPI, los workflows n8n, Neo4j, PyTorch Geometric, los informes y la visualización Neo4j NVL.

El flujo orquestado reproducido es:

```text
CSV NetFlow del escenario
-> normalización en Python
   |-> grafo temporal en Neo4j
   `-> entrenamiento, puntuación y evaluación en PyTorch Geometric
       -> puntuaciones de anomalía -> Neo4j
-> consulta, informes, Neo4j NVL y resumen de alerta
```

Neo4j almacena y permite consultar el grafo. El entrenamiento y la inferencia se ejecutan fuera de Neo4j mediante PyTorch Geometric. FastAPI expone operaciones controladas y n8n las orquesta. La extracción directa Neo4j→PyG Fold 3 se documenta como una extensión validada por separado y no forma parte de los seis workflows actuales.

## 2. Componentes del repositorio

El workspace actual es un único repositorio Git organizado como monorepo, con tres módulos técnicos. Esta disposición es la recomendada para publicar el TFG porque conserva en un mismo commit la compatibilidad entre código Python, workflows y consultas Neo4j. Si se publican como tres repositorios independientes, deben clonarse como directorios hermanos con los nombres `tfg-gnn`, `tfg-n8n` y `tfg-neo4j`, y mantener `deployment/` en un directorio padre común.

| Módulo | Ruta | Responsabilidad |
|---|---|---|
| GNN y API | `tfg-gnn/` | Preprocesamiento, PyTorch Geometric, FastAPI, análisis e informes |
| Orquestación | `tfg-n8n/` | Workflows actuales y archivo histórico de exports |
| Grafo | `tfg-neo4j/` | Restricciones, índices y consultas Cypher |
| Despliegue | `deployment/` | Imagen GNN, composición Podman y plantilla de variables |
| Documentación | `docs/` | Despliegue, arquitectura, metodología y operación |

Los tres servicios se conectan a la red Podman `tfg-net`:

| Contenedor | Imagen de referencia | Puerto local | Persistencia |
|---|---|---:|---|
| `TFG-gnn` | Construida con Python 3.11 y PyTorch CPU | `8000` | Repositorio montado en `/workspace` |
| `TFG-neo4j` | Neo4j 5 Community | `7474`, `7687` | Volúmenes `neo4j_*` |
| `TFG-n8n` | n8n 2.20.9 | `5678` | Volumen `n8n_data` |

Las versiones verificadas durante el desarrollo fueron Python `3.11.15`, Neo4j `5.26.26` y n8n `2.20.9`. Las dependencias Python están fijadas en `tfg-gnn/requirements.txt`; las del frontend NVL están fijadas mediante `package-lock.json`.

## 3. Requisitos previos

Se recomienda:

- Git;
- Podman Desktop o Podman CLI con máquina Linux iniciada;
- un proveedor compatible con `podman compose`;
- 12-16 GB de RAM y al menos 20 GB libres para datos, imágenes y artefactos;
- CPU de 64 bits; no se requiere GPU;
- Node.js 18 o posterior solo si se desea compilar NVL fuera del contenedor.

En Windows:

```powershell
podman machine init
podman machine start
podman info
podman compose version
```

`podman machine init` solo es necesario la primera vez. Si `podman compose version` falla, debe instalarse o configurarse un proveedor Compose compatible con Podman.

## 4. Clonado y datos no incluidos

Clonar el repositorio y entrar en su raíz:

```powershell
git clone <URL_DEL_REPOSITORIO> TFG
Set-Location TFG
```

GitHub no contiene los datasets originales, CSV procesados, volcados de Neo4j, puntuaciones masivas ni informes regenerables. Para FOX deben obtenerse los ficheros del [AIT Netflow Data Set oficial](https://zenodo.org/records/13168643) y colocarse exactamente así:

```text
tfg-gnn/data/raw/fox/
├── tcp_complete.csv
├── tcp_nocomplete.csv
└── udp_complete.csv
```

Para reproducir los experimentos entre escenarios, usar la misma estructura:

```text
tfg-gnn/data/raw/harrison/
tfg-gnn/data/raw/wheeler/
```

Los nombres, formato y procedencia del dataset deben conservarse. No se deben publicar copias locales del dataset sin comprobar antes sus condiciones de distribución.

## 5. Secretos y configuración local

Crear una configuración local a partir de la plantilla:

```powershell
Copy-Item .env.example .env
```

Editar `.env` y sustituir como mínimo:

- `NEO4J_PASSWORD`: contraseña local robusta;
- `N8N_ENCRYPTION_KEY`: cadena aleatoria de al menos 32 caracteres.

No reutilizar los marcadores de la plantilla. `.env`, tokens y credenciales están excluidos de Git y no deben aparecer en capturas, informes o exports.

El workflow actual de alertas solo prepara un resumen sin enviarlo. Si se desea un envío real a Discord, debe añadirse un nodo oficial y crear su credencial dentro de n8n. El token no se escribe en los JSON ni en variables versionadas.

## 6. Despliegue recomendado con Podman Compose

Crear una única red compartida. El comando es idempotente salvo por el aviso de que la red ya existe:

```powershell
podman network inspect tfg-net *> $null
if ($LASTEXITCODE -ne 0) { podman network create tfg-net }
```

Construir y levantar los tres servicios:

```powershell
podman compose --env-file .env -f deployment/compose.yaml up -d --build
```

Comprobar su estado:

```powershell
podman ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
podman logs --tail 50 TFG-gnn
podman logs --tail 50 TFG-neo4j
podman logs --tail 50 TFG-n8n
```

Puntos de acceso:

- API y documentación: `http://localhost:8000/docs`;
- salud de la API: `http://localhost:8000/health`;
- Neo4j Browser: `http://localhost:7474/browser`;
- n8n: `http://localhost:5678`.

Comprobación rápida desde PowerShell:

```powershell
Invoke-RestMethod http://localhost:8000/health
Invoke-WebRequest -UseBasicParsing http://localhost:7474
Invoke-WebRequest -UseBasicParsing http://localhost:5678/healthz
```

La respuesta de la API debe contener `status: ok` y `service: TFG-gnn`.

## 7. Qué configura cada contenedor

### 7.1 `TFG-gnn`

`deployment/Containerfile.gnn` crea una imagen CPU con Python 3.11, PyTorch, PyTorch Geometric, FastAPI, las dependencias científicas y Node/npm para compilar el frontend NVL. El repositorio se monta en `/workspace` y la API se ejecuta desde `/workspace/tfg-gnn`:

```text
uvicorn scripts.api.pipeline_api:app --host 0.0.0.0 --port 8000
```

El contenedor recibe únicamente la URI y las credenciales locales de Neo4j. Los datos y resultados se escriben bajo `tfg-gnn/data/`, que permanece fuera de Git cuando contiene artefactos masivos.

### 7.2 `TFG-neo4j`

Neo4j usa volúmenes separados para datos, logs, importaciones y plugins. El directorio `tfg-neo4j/cypher/` se monta en modo de solo lectura. La base queda disponible internamente en `bolt://TFG-neo4j:7687` y externamente en `bolt://localhost:7687`.

Aplicar las restricciones iniciales una sola vez:

```powershell
podman exec TFG-neo4j bash -lc 'cypher-shell -u neo4j -p "$NEO4J_PASSWORD" -f /workspace/cypher/00_constraints.cypher'
```

Las restricciones son idempotentes porque usan `IF NOT EXISTS`.

### 7.3 `TFG-n8n`

n8n conserva usuarios, credenciales y workflows en el volumen `n8n_data`. Los seis exports actuales se montan en `/files/workflows` en modo de solo lectura. En el primer acceso a `http://localhost:5678` debe crearse el usuario propietario local.

Los exports están inactivos por defecto. Pueden importarse desde la interfaz o con:

```powershell
podman exec TFG-n8n n8n import:workflow --separate --input=/files/workflows
```

Después de importar, abrir cada workflow y comprobar que las peticiones apuntan a `http://TFG-gnn:8000`. El workflow 04 genera un resumen offline y no contiene un nodo Discord. Para realizar un envío real debe añadirse ese nodo y asignarle una credencial local; el repositorio no contiene el token.

La configuración `N8N_SECURE_COOKIE=false` está destinada exclusivamente al acceso local por HTTP. En un despliegue remoto debe usarse HTTPS, activar la cookie segura y aplicar autenticación, control de acceso y restricciones de red.

## 8. Preparación y validación del dataset FOX

Antes de procesar, comprobar los tres CSV:

```powershell
Invoke-RestMethod http://localhost:8000/dataset/check-raw-fox
```

Preparar y validar la separación metodológica:

```powershell
Invoke-RestMethod -Method Post http://localhost:8000/dataset/prepare-netflow-fox
Invoke-RestMethod -Method Post http://localhost:8000/dataset/validate-netflow-fox
```

Se generan principalmente:

```text
tfg-gnn/data/processed/fox/netflow_fox.csv
tfg-gnn/data/processed/fox/validacion_fox.csv
tfg-gnn/data/processed/fox/netflow_fox_summary.json
tfg-gnn/data/processed/fox/netflow_fox_validation_summary.json
```

`netflow_fox.csv` contiene tráfico y atributos estructurales. `validacion_fox.csv` contiene ground truth y solo se usa para limpiar de forma controlada el entrenamiento, evaluar y generar informes. No debe incorporarse a `x`, `edge_attr` ni a las características del modelo.

Como referencia, FOX debe producir `351908` filas en cada CSV procesado y `6864` ventanas temporales. Una diferencia obliga a revisar la versión o ubicación de los ficheros de entrada antes de continuar.

## 9. Carga del grafo temporal

La importación no borra Neo4j por defecto:

```powershell
$body = @{
  input_csv = "data/processed/fox/netflow_fox.csv"
  resetDatabase = $false
  window_size_seconds = 60
} | ConvertTo-Json

Invoke-RestMethod -Method Post `
  -Uri http://localhost:8000/neo4j/import-netflow-windows `
  -ContentType application/json `
  -Body $body
```

Conteos de referencia:

| Elemento | Conteo esperado |
|---|---:|
| `Device` | 11370 |
| `Service` | 29483 |
| `TimeWindow` | 6864 |
| `OBSERVED_IN_WINDOW` | 101093 |

La respuesta también debe indicar que no existen propiedades de ground truth en el grafo base.

No usar `resetDatabase=true` salvo en una base desechable y con autorización explícita. Ese parámetro elimina el contenido previo antes de reconstruir el grafo.

## 10. Ejecución de los workflows actuales

El orden operativo es:

| Nº | Workflow | Ejecución y efecto |
|---:|---|---|
| 00 | Preparar Dataset FOX desde CSV Raw | Prepara y valida los CSV |
| 01 | Importar ventanas temporales a Neo4j | Carga el grafo sin reset por defecto |
| 02 | Entrenamiento y puntuacion modelo GNN | Entrena, puntúa y evalúa `pyg_gnn_v2_netflow`; es costoso |
| 03 | Enriquecer Neo4j con scores GNN | Importa explícitamente los scores del modelo principal |
| 04 | Notificar anomalias GNN en Discord | Genera el resumen offline; no envía el mensaje |
| 05 | Generar reporte y vistas Neo4j | Genera el informe final a partir del estado disponible |

El workflow 02 actual reproduce la estrategia principal con entrenamiento entre el 15 y el 16 de enero; no ejecuta Fold 3 ni extrae el grafo desde Neo4j. La reproducción Neo4j→PyG Fold 3 se describe en la sección 12.

Recomendación para una primera ejecución:

1. Ejecutar 00 y revisar sus validaciones.
2. Ejecutar 01 con `resetDatabase=false` y contrastar los conteos.
3. Antes del workflow 02, comprobar sus periodos temporales, rutas y lista de exclusión; usa `safe_audit_only=false` y lanza entrenamiento real.
4. Revisar los artefactos y métricas producidos por 02 antes de continuar.
5. Ejecutar 03 únicamente si se desea importar esos scores en Neo4j y se ha protegido el estado anterior.
6. Ejecutar 04 para generar y revisar el resumen. Añadir un nodo Discord solo si se autoriza el envío.
7. Generar los informes y vistas con 05.

La validación Neo4j→PyG Fold 3 no se ejecuta con estos workflows. Para reproducirla, seguir la sección 12.

Los workflows de `tfg-n8n/workflows_legacy/` son históricos y no deben mezclarse con esta secuencia.

## 11. Reproducción del Fold 3 experimental CSV/Python

La reproducción principal usa una división temporal: entrenamiento hasta `2022-01-17 09:04:45` y prueba desde `2022-01-17 09:04:46`. El siguiente comando entrena un modelo nuevo y no importa puntuaciones a Neo4j:

```powershell
podman exec -it TFG-gnn python scripts/gnn/train_score_evaluate_netflow.py `
  --model-type pyg_gnn_v2_netflow `
  --run-id reproduction_fox_fold3 `
  --fold-id fold3 `
  --train-start 2022-01-15T00:00:00 `
  --train-end 2022-01-17T09:04:45 `
  --test-start 2022-01-17T09:04:46 `
  --test-end 2022-01-19T23:59:59 `
  --exclude-ip 192.168.130.77 `
  --validation-csv data/processed/fox/validacion_fox.csv `
  --threshold-method train_percentile `
  --threshold-percentile 99 `
  --output-subdir folds/reproduction_fold3
```

La IP excluida se usa únicamente para evitar contaminación del entrenamiento y para evaluación posterior; no es una característica del modelo. Como referencia, Fold 3 obtuvo precision `0.9822`, recall `0.9947` y F1 `0.9884`. Pequeñas diferencias pueden aparecer por plataforma, versiones o aleatoriedad numérica; deben registrarse junto con la semilla y el entorno.

## 12. Reproducción operativa Neo4j a PyTorch Geometric

Primero comprobar el plan sin entrenamiento:

```powershell
$body = @{
  scenario = "fox"
  fold = "fold3"
  run_id = "reproduction_neo4j_fold3_dry_run"
  train_start = "2022-01-15T00:00:00"
  train_end = "2022-01-17T09:04:45"
  test_start = "2022-01-17T09:04:46"
  test_end = "2022-01-19T23:59:59"
  exclude_ip = @("192.168.130.77")
  dry_run = $true
  import_scores_to_neo4j = $false
} | ConvertTo-Json

Invoke-RestMethod -Method Post `
  -Uri http://localhost:8000/gnn/train-from-neo4j `
  -ContentType application/json `
  -Body $body
```

Para ejecutar la reproducción completa, cambiar únicamente `dry_run` a `$false`. La operación extrae el grafo desde Neo4j, prepara los tensores PyG, entrena, puntúa y evalúa. No importa puntuaciones a Neo4j.

Artefactos principales:

```text
tfg-gnn/data/gnn/neo4j_to_pyg/fox_fold3/
tfg-gnn/models/neo4j_gnn_v2_netflow/fox_fold3_pre_attack_train/
tfg-gnn/data/reports/neo4j_to_pyg/fox_fold3/
```

La referencia validada contiene `101093` relaciones agregadas, `0` claves perdidas y `0` diferencias numéricas en los atributos principales. El F1 de referencia es `0.988439`. Esta prueba valida Fold 3 como caso operativo; no significa que todos los folds o experimentos entre escenarios se hayan recalculado desde Neo4j.

## 13. Importación de puntuaciones y separación entre runs

El workflow 03 importa las puntuaciones generadas por el workflow 02 desde `data/gnn/netflow_fox/gnn_scores.csv`. Esta operación actualiza las propiedades activas del grafo y debe ejecutarse solo después de revisar el run y proteger cualquier estado que se quiera conservar.

La reproducción Neo4j→PyG de la sección anterior no cambia las puntuaciones activas por sí sola. Para generar vistas con sus resultados sobre un despliegue nuevo puede realizarse una importación explícita, pero solo sobre una base desechable o después de hacer una copia de seguridad.

Advertencia: el endpoint siguiente actualiza `anomalyScore`, `isAnomaly` y propiedades relacionadas de las relaciones existentes. El ejemplo se refiere a una reproducción nueva de Fold 3 y no describe lo ocurrido en la prueba original.

```powershell
$body = @{
  scores_csv = "data/gnn/neo4j_to_pyg/fox_fold3/neo4j_fold3_scores.csv"
  metrics_json = "data/gnn/neo4j_to_pyg/fox_fold3/neo4j_fold3_metrics.json"
  model_type = "pyg_gnn_v2_netflow_neo4j_fold3_reproduction"
} | ConvertTo-Json

Invoke-RestMethod -Method Post `
  -Uri http://localhost:8000/neo4j/import-netflow-gnn-scores `
  -ContentType application/json `
  -Body $body
```

Esta importación sirve para una reproducción local nueva. No debe utilizarse para afirmar que las puntuaciones de la prueba original Neo4j a PyG fueron importadas como activas.

## 14. Informes y Neo4j NVL

Generar el informe final mediante la API:

```powershell
$body = @{
  top_n = 25
  include_html = $true
  include_markdown = $true
  include_tables = $true
  include_interactive = $true
} | ConvertTo-Json

Invoke-RestMethod -Method Post `
  -Uri http://localhost:8000/reports/generate-final-report `
  -ContentType application/json `
  -Body $body
```

Para exportar y compilar el informe Neo4j NVL:

```powershell
podman exec -it TFG-gnn bash -lc "npm --prefix reports_nvl ci && python scripts/reporting/generate_neo4j_nvl_report.py --skip-npm-install --scenario fox --max-communications 100"
```

Salida principal:

```text
tfg-gnn/data/reports/neo4j_nvl/interactive_report/index.html
```

El navegador consume JSON estático; no se conecta directamente a Neo4j ni recibe credenciales. El informe puede abrirse directamente o servirse localmente:

```powershell
Set-Location tfg-gnn/data/reports/neo4j_nvl/interactive_report
python -m http.server 8080
```

Abrir después `http://localhost:8080`.

## 15. Validaciones antes de considerar reproducido el sistema

Comprobar:

- los tres servicios están activos y comparten `tfg-net`;
- `/health` responde correctamente;
- los CSV de tráfico y validación tienen el mismo número de filas;
- la validación no detecta columnas prohibidas en `netflow_fox.csv`;
- Neo4j contiene los conteos esperados y no contiene ground truth como atributo del grafo base;
- la extracción Neo4j a PyG no pierde claves ni modifica los valores numéricos;
- el entrenamiento informa de `usesPytorchGeometric=true`, conectividad del grafo y atributos de arista;
- las puntuaciones solo se importan cuando se autoriza expresamente;
- los HTML y JSON no contienen credenciales;
- los workflows actuales son los seis de `tfg-n8n/workflows/`.

Validaciones estáticas que no entrenan ni acceden a Neo4j:

```powershell
podman exec TFG-gnn python -m compileall -q scripts
podman exec TFG-gnn python -c "from scripts.api.pipeline_api import app; print(len(app.routes))"
```

## 16. Copias de seguridad y restauración

Antes de un reset o de importar puntuaciones, detener Neo4j y copiar los volúmenes mediante las herramientas de Podman o crear un dump con las utilidades oficiales de Neo4j. No copiar el directorio `/data` mientras Neo4j está escribiendo.

La configuración usa volúmenes con nombre. Listarlos con:

```powershell
podman volume ls
```

Detener sin borrar datos:

```powershell
podman compose --env-file .env -f deployment/compose.yaml down
```

Eliminar contenedores y volúmenes del despliegue de prueba:

```powershell
podman compose --env-file .env -f deployment/compose.yaml down -v
```

`down -v` es destructivo y solo debe usarse cuando se quiera eliminar completamente la reproducción local.

## 17. Resolución de problemas

| Síntoma | Comprobación | Solución habitual |
|---|---|---|
| n8n no alcanza FastAPI | `podman network inspect tfg-net` | Confirmar que ambos contenedores están en `tfg-net` y que se usa `http://TFG-gnn:8000` |
| FastAPI no alcanza Neo4j | `podman logs TFG-gnn` | Revisar `NEO4J_URI`, usuario y contraseña en `.env` |
| `/health` no responde | `podman logs TFG-gnn` | Reconstruir la imagen y comprobar el puerto `8000:8000` |
| Faltan CSV | `/dataset/check-raw-fox` | Corregir nombres y rutas bajo `data/raw/fox/` |
| Conteos diferentes | Resúmenes de preprocesamiento | Verificar versión y contenido del dataset antes de entrenar |
| NVL no compila | `node --version`, `npm --version` | Usar Node 18+ o reconstruir `TFG-gnn`; ejecutar `npm ci` |
| Workflow 04 no envía a Discord | El export solo genera un resumen | Añadir un nodo oficial y una credencial local si se desea envío real |
| El entrenamiento tarda | CPU/RAM y logs | Es una operación pesada; reducir épocas solo para diagnóstico, no para comparar con las métricas publicadas |

## 18. Trazabilidad y publicación científica

Para cada reproducción conviene registrar:

- commit exacto del repositorio;
- fecha y sistema operativo;
- versiones de Podman, Python, Neo4j y n8n;
- hash o versión de los ficheros del dataset;
- parámetros, periodos temporales y semilla del entrenamiento;
- identificador del run y rutas de los artefactos;
- si se realizó o no una importación de puntuaciones en Neo4j;
- diferencias respecto a las métricas de referencia.

Nunca versionar `.env`, credenciales n8n, tokens de Discord, volcados con información sensible ni datasets sin permiso. Los modelos `.pt` deben cargarse únicamente desde una copia confiable del repositorio.
