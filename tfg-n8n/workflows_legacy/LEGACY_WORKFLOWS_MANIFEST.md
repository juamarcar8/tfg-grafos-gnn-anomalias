# Legacy workflows n8n

Fecha de migracion: 2026-06-25

Los exports antiguos del flujo 00-09 se conservan fuera de `tfg-n8n/workflows/`. La carpeta activa contiene exclusivamente los seis workflows actuales 00-05.

## Workflows archivados

| Archivo | Motivo |
|---|---|
| `00 - Preparar Dataset FOX desde CSV Raw.json` | Sustituido por Workflow 00 v2, que separa `netflow_fox.csv` y `validacion_fox.csv`. |
| `01 - Importar ventanas temporales a Neo4j.json` | Sustituido por Workflow 01 v2, con `resetDatabase=false` por defecto y sin ground truth en grafo base. |
| `02 - Construir capas de análisis en Neo4j.json` | Integracion analitica antigua retirada del flujo activo para evitar mezclar etiquetas manuales con el grafo base. |
| `03 - Preparar dataset GNN desde Neo4j.json` | La preparación, entrenamiento y puntuación del modelo principal se consolidan en el Workflow 02 actual; la extensión Neo4j→PyG se ejecuta por separado. |
| `04 - Entrenar modelo GNN.json` | Su función principal se consolida en el Workflow 02 actual. |
| `05 - Ejecutar inferencia GNN.json` | Su función de puntuación se consolida en el Workflow 02 actual. |
| `06 - Importar scores GNN a Neo4j.json` | Sustituido por el Workflow 03 actual, que realiza una importación explícita. |
| `07 - Notificar anomalías GNN en Discord.json` | Sustituido parcialmente por el Workflow 04, que prepara el resumen pero no lo envía. |
| `08 - Generar vistas graficas de anomalias.json` | La generación de vistas se integra en el sistema de informes y en Neo4j NVL. |
| `09 - Generar informe automatico de analisis.json` | Sustituido por el Workflow 05 actual. |

## Reglas

- No importarlos de nuevo en n8n como flujo activo.
- Si se necesita recuperar algun comportamiento, migrarlo explicitamente a endpoints/scripts v2.
- Los bloques de credenciales y los identificadores de webhook se han eliminado de los exports publicados. Deben reasignarse localmente al importar un workflow que los necesite.
