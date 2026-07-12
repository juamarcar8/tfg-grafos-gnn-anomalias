# Despliegue local con Podman

Esta carpeta contiene la configuración reproducible de los tres servicios del TFG:

- `TFG-gnn`: Python, FastAPI, PyTorch Geometric y generación de informes;
- `TFG-neo4j`: persistencia y consulta del grafo temporal;
- `TFG-n8n`: orquestación de las operaciones expuestas por FastAPI.

Inicio resumido:

```powershell
Copy-Item .env.example .env
# Editar .env y sustituir los marcadores.
podman machine start
podman network create tfg-net
podman compose --env-file .env -f deployment/compose.yaml up -d --build
```

La secuencia completa, la preparación de los datasets, la importación de workflows, los modos seguros y las comprobaciones de reproducibilidad se documentan en [`docs/despliegue_reproducible.md`](../docs/despliegue_reproducible.md).
