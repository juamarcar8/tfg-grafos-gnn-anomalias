# Informe Neo4j NVL para FOX

Frontend mínimo y aislado para visualizar grafos de presentación FOX con Neo4j NVL. Los JSON incluidos como demostración corresponden a la validación Neo4j→PyG Fold 3, el mejor fold temporal consolidado.

La versión actual usa:

- `@neo4j-nvl/base`
- `@neo4j-nvl/interaction-handlers`

La primera prueba con solo `@neo4j-nvl/base` renderizaba el grafo, pero no activaba interacción completa. Ahora se añaden explícitamente:

- `DragNodeInteraction`
- `PanInteraction`
- `ZoomInteraction`
- `ClickInteraction`
- `HoverInteraction`

La app no se conecta a Neo4j desde el navegador. Consume JSON estático generado por:

```powershell
podman exec -it TFG-gnn bash -lc "cd /workspace/tfg-gnn && python scripts/reporting/export_neo4j_nvl_graphs.py --scenario fox --max-communications 100"
```

Los JSON generados se copian a:

```text
tfg-gnn/reports_nvl/public/graphs/
```

La demo versionada se generó desde `neo4j_fold3_scores.csv`. Es una vista estática: no utiliza los scores activos de Neo4j, no importa puntuaciones y no sobrescribe `anomalyScore` ni `isAnomaly`. Una nueva ejecución del exportador puede reemplazar estos JSON con los datos del despliegue local.

## Desarrollo

Si tienes Node/npm instalado:

```powershell
cd tfg-gnn/reports_nvl
npm ci
npm run build
```

`node_modules/` y `dist/` son directorios regenerables y no se versionan. El código fuente, el lockfile y los JSON públicos de demostración sí forman parte del repositorio.

El build genera `dist/`, que se copia al informe final:

```text
tfg-gnn/data/reports/neo4j_nvl/interactive_report/
```

## Vistas

- Topología completa.
- Solo zonas.
- DMZ.
- INTRANET.
- INTERNET EXTERNO.
- Comunicaciones activas.
- Comunicaciones hacia DMZ.
- Comunicaciones hacia INTRANET.
- Comunicaciones hacia INTERNET EXTERNO.
- Top IPs anómalas.
- Top ventanas anómalas.

## Seguridad

No hay credenciales en el HTML ni en los JSON. La conexión a Neo4j solo ocurre en Python dentro del entorno del proyecto.

## Interacción

El informe permite:

- arrastrar nodos;
- pan del canvas;
- zoom con rueda;
- click en nodos y relaciones para ver detalle;
- hover con etiqueta rápida;
- fit/reset/zoom desde botones;
- ocultar el panel lateral.

Los datos se cargan desde `graphs-data.js` embebido para que el HTML pueda abrirse localmente, y también se conservan JSON separados en `graphs/`.

En las vistas de comunicaciones, una IP asociada a un activo conocido se representa mediante un único nodo de activo. Por ejemplo, las relaciones de `172.17.130.196` parten del nodo VPN y no de un segundo nodo duplicado con la misma IP.
