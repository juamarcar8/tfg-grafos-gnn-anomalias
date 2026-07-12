# Configuración de alcance y topología

| Archivo | Uso |
|---|---|
| `network_scope.yaml` | Configuración activa de clasificación y referencia al contexto FOX |
| `network_scope.example.yaml` | Plantilla genérica para adaptar otro escenario |
| `entorno_empresa.yaml` | Zonas y activos conocidos del laboratorio FOX |

Esta información se utiliza para consulta, topología, visualización e informes. No se incorpora a `x`, `edge_attr`, al entrenamiento ni a la selección del umbral de la GNN.

La semántica y las reglas de adaptación se documentan en [`../../docs/network_scope.md`](../../docs/network_scope.md).
