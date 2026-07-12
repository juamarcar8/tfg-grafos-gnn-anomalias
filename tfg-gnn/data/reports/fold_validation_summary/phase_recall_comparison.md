| Fase                 | Fold 1 recall | Fold 2 recall | Fold 3 recall | Comentario                                                                       |
| -------------------- | ------------- | ------------- | ------------- | -------------------------------------------------------------------------------- |
| dnsteal              | 0.0           | 0.0           | 0.0           | Recall 0.0 en los tres folds; baja senal NetFlow y solapamiento con DNS benigno. |
| network_scans        | 0.999         | 0.999         | 0.999         | Recall muy alto; anomalia estructural/volumetrica clara.                         |
| service_scans        | 0.9966        | 0.9966        | 0.9967        | Recall muy alto; fanout y exploracion separan bien.                              |
| wpscan               | 0.5           | 0.5           | 0.5           | Recall parcial con muy pocos positivos evaluables.                               |
| dirb                 | 0.561         | 0.561         | 0.561         | Recall parcial; trafico web puede parecerse a actividad normal.                  |
| cracking             | 0.9892        | 0.9892        | 0.9884        | Recall muy alto; patron queda bien separado.                                     |
| service_stop         |               |               |               | Sin positivos evaluables o fase diluida.                                         |
| webshell             |               |               |               | Sin positivos evaluables en la agregacion relation-window.                       |
| reverse_shell        |               |               |               | Sin positivos evaluables en la agregacion relation-window.                       |
| privilege_escalation |               |               |               | Sin positivos evaluables en la agregacion relation-window.                       |
