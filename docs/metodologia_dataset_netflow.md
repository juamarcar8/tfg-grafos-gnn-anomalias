# Preparación metodológica del dataset NetFlow

## Entradas FOX

```text
tfg-gnn/data/raw/fox/tcp_complete.csv
tfg-gnn/data/raw/fox/tcp_nocomplete.csv
tfg-gnn/data/raw/fox/udp_complete.csv
```

Estos ficheros no se distribuyen en GitHub. Deben obtenerse de la fuente autorizada del dataset AIT y conservar sus nombres originales.

## Preparación

El script `scripts/preprocessing/prepare_netflow_fox.py`, expuesto como `POST /dataset/prepare-netflow-fox`, normaliza y alinea las tres fuentes. Genera:

```text
tfg-gnn/data/processed/fox/netflow_fox.csv
tfg-gnn/data/processed/fox/validacion_fox.csv
tfg-gnn/data/processed/fox/netflow_fox_summary.json
```

`scripts/preprocessing/validate_netflow_fox.py`, expuesto como `POST /dataset/validate-netflow-fox`, genera además:

```text
tfg-gnn/data/processed/fox/netflow_fox_validation_summary.json
```

## Separación entre tráfico y validación

`netflow_fox.csv` contiene únicamente información utilizable para construir el grafo y calcular variables del modelo:

- direcciones, puerto y protocolo;
- instante de inicio y ventana temporal;
- bytes, paquetes, flujos y duración;
- identificadores deterministas de flujo, servicio y relación.

`validacion_fox.csv` contiene la información externa de referencia, incluidas etiquetas, fases y roles. Se alinea mediante `flow_id` y solo puede usarse para:

- excluir contaminación conocida del periodo de entrenamiento;
- evaluar las predicciones después de la inferencia;
- analizar errores y generar explicaciones o informes.

No se incorpora a `x`, `edge_attr` ni a las variables de entrenamiento.

## Grafo temporal

El endpoint `POST /neo4j/import-netflow-windows` importa exclusivamente `netflow_fox.csv` y crea:

```text
(:Device)-[:OBSERVED_IN_WINDOW]->(:Service)
                         |
                         +-- windowId -> (:TimeWindow)
```

La relación representa una comunicación agregada dentro de una ventana de 60 segundos. La información de validación no se almacena como propiedad del grafo base.

## Conteos de referencia

| Elemento | Resultado FOX |
|---|---:|
| Filas de `netflow_fox.csv` | 351908 |
| Filas de `validacion_fox.csv` | 351908 |
| Ventanas temporales | 6864 |
| Relaciones `OBSERVED_IN_WINDOW` | 101093 |
| IPs origen activas con bytes mayores que cero | 53 |
| Columnas prohibidas detectadas en el tráfico | 0 |
