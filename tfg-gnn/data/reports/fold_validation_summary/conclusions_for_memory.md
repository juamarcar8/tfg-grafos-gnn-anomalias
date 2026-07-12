# Seccion para memoria: validacion temporal por bloques

Para evaluar la robustez temporal del modelo `pyg_gnn_v2_netflow` se realizaron tres particiones cronologicas. Esta estrategia evita el sesgo de una validacion aleatoria, que podria mezclar trafico futuro en entrenamiento y producir resultados optimistas. En todos los folds se mantuvieron la misma arquitectura y las mismas features; las etiquetas del dataset se usaron unicamente para limpiar el entrenamiento de contaminacion conocida y para evaluar despues.

Los resultados muestran una mejora progresiva al aumentar el contexto normal de entrenamiento. Fold 1, con un solo dia de trafico normal, obtiene F1 = 0.9454. Fold 2, con dos dias, sube a F1 = 0.9756. Fold 3, entrenado hasta justo antes del primer ataque, alcanza F1 = 0.9884, con precision = 0.9822 y recall = 0.9947. Tambien se reducen los falsos positivos y falsos negativos.

El ataque principal del dia 18 se detecta con recall cercano a 0.997 en todos los folds, lo que indica que las anomalias de exploracion, escaneo y actividad estructural quedan bien representadas por las features NetFlow y la GNN. Sin embargo, `dnsteal` mantiene recall 0.0. El analisis raw muestra que `data exfiltration` aparece como UDP/53, con bajo volumen y comportamiento muy parecido al DNS benigno; ademas, existe una discrepancia temporal entre los flujos raw etiquetados y la ventana oficial `dnsteal`.

La conclusion metodologica es que el fallo de `dnsteal` no parece deberse a falta de contexto normal, sino a falta de senal diferenciable a nivel NetFlow agregado. Antes de modificar arquitectura o features, el siguiente paso recomendado es evaluar generalizacion entre escenarios, entrenando en FOX y probando en HARRISON, para medir si el modelo aprende patrones transferibles.
