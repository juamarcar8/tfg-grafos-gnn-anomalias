# Metodología del modelo GNN

## Modelo final

El modelo experimental final es `pyg_gnn_v2_netflow`, una red neuronal de grafos implementada con PyTorch Geometric. Construye un objeto `Data` con:

- `x`: variables de los nodos;
- `edge_index`: conectividad dirigida del grafo;
- `edge_attr`: variables de cada comunicación agregada.

El codificador utiliza dos capas `GINEConv`, por lo que los atributos de arista intervienen en la propagación de información. Un decodificador reconstruye las variables de las relaciones. El error de reconstrucción se compara con un umbral para producir la puntuación y la marca de anomalía.

Neo4j no entrena la GNN. En la validación adicional Neo4j→PyG, los scripts extraen de Neo4j las relaciones y las convierten al mismo formato PyTorch Geometric. Esta extensión no forma parte de los seis workflows n8n actuales.

## Variables utilizadas

Las variables de nodo resumen únicamente el tráfico limpio disponible durante el entrenamiento:

- bytes, paquetes y flujos de entrada y salida;
- número de servicios contactados por un origen;
- número de orígenes observados por un servicio;
- indicadores de tipo de nodo.

Las variables de arista incluyen:

- bytes, paquetes, flujos y duración;
- promedios por flujo;
- puerto y protocolo codificados;
- fuente TCP completa, TCP incompleta o UDP;
- frecuencia previa de la relación;
- apertura previa del origen y popularidad previa del servicio;
- indicador de primera observación.

Las transformaciones logarítmicas se calculan a partir de estas cantidades de tráfico. No introducen información de validación.

## Información prohibida

No se utilizan como entrada:

- etiquetas o condición maliciosa;
- fase de ataque;
- rol o identidad del atacante;
- `scope`, `networkZone` o `serviceKind`;
- nombres de activos o contexto empresarial;
- cualquier otra columna procedente del ground truth.

`validacion_fox.csv` solo interviene en la limpieza controlada del entrenamiento y en la evaluación posterior.

## Entrenamiento y umbral

El modelo aprende el comportamiento normal reconstruyendo comunicaciones limpias. La semilla de referencia es `42`. El umbral activo corresponde al percentil 99 del error observado durante el entrenamiento limpio. Las etiquetas no se usan para seleccionar ese umbral; los barridos posteriores son únicamente diagnósticos.

Los folds temporales separan cronológicamente entrenamiento y prueba. Fold 3 utiliza tráfico normal hasta `2022-01-17 09:04:45` y evalúa desde `2022-01-17 09:04:46` hasta el final de FOX.

## Validación Neo4j a PyTorch Geometric

La prueba operativa Fold 3 usa:

```text
scripts/gnn/extract_neo4j_graph_for_pyg.py
scripts/gnn/validate_neo4j_pyg_parity.py
scripts/gnn/train_score_evaluate_from_neo4j.py
```

La extracción recuperó las `101093` relaciones agregadas, sin claves perdidas ni diferencias numéricas en las variables principales. La evaluación obtuvo F1 `0.988439`, frente a `0.988402` en la ejecución CSV/Python de referencia.

Esta validación no implica que todos los folds o experimentos entre escenarios se hayan repetido desde Neo4j. Tampoco importó sus puntuaciones como activas.
