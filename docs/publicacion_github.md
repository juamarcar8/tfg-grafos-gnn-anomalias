# Publicación del repositorio en GitHub

## 1. Decisión previa: licencia

El repositorio todavía no contiene un archivo `LICENSE`. Antes de publicarlo debe elegirse una licencia con conocimiento de sus efectos:

- **MIT**: opción sencilla si se desea permitir reutilización con atribución y sin garantías;
- **Apache-2.0**: similar, con cláusulas explícitas sobre patentes;
- sin licencia: el código será visible, pero terceros no tendrán permiso general para reutilizarlo.

Para un TFG publicado como código de referencia, MIT suele ser una opción práctica, pero debe confirmarse con los tutores y con la normativa de la universidad. No se debe copiar una licencia al repositorio hasta tomar esa decisión.

## 2. Revisión local antes del primer commit público

Desde la raíz de la copia local del repositorio:

```powershell
git status --short
git diff --check
git check-ignore .env
git ls-files .env
git ls-files | Select-String -Pattern 'node_modules|__pycache__|data/raw|data/processed|\.env$'
```

Resultados esperados:

- `.env` aparece como ignorado en `git check-ignore`;
- `git ls-files .env` no devuelve nada;
- no se incluyen datasets, cachés, dependencias instaladas ni builds;
- los cambios mostrados por `git status` corresponden a la limpieza documentada.

Ejecutar después las validaciones estáticas descritas en el README. No es necesario entrenar, inferir, ejecutar workflows ni acceder a Neo4j para publicar.

## 3. Crear el repositorio público

1. Iniciar sesión en [GitHub](https://github.com/) con la cuenta `juamarcar8`.
2. Seleccionar **New repository**.
3. Usar como nombre recomendado `tfg-grafos-gnn-anomalias`.
4. Añadir una descripción breve: `Código y artefactos reproducibles del TFG sobre detección de anomalías NetFlow con grafos, PyTorch Geometric, Neo4j y n8n`.
5. Seleccionar **Public**.
6. No inicializar README, `.gitignore` ni licencia desde la web si esos archivos se van a gestionar localmente.
7. Crear el repositorio vacío.

## 4. Preparar y subir la versión local

Revisar primero el contenido exacto que se incluirá:

```powershell
git add .
git status --short
git diff --cached --check
git diff --cached --stat
```

Cuando la lista sea correcta:

```powershell
git commit -m "Publica la versión reproducible del TFG"
git branch -M main
git remote add origin https://github.com/juamarcar8/tfg-grafos-gnn-anomalias.git
git push -u origin main
```

Si ya existiera un remoto, no ejecutar `git remote add` hasta revisar `git remote -v`. No introducir un token en la URL: Git Credential Manager o el navegador gestionan la autenticación.

## 5. Verificación en GitHub

Comprobar en la interfaz web:

- README renderizado correctamente;
- carpetas `tfg-gnn`, `tfg-n8n`, `tfg-neo4j`, `deployment` y `docs` presentes;
- exactamente seis JSON actuales en `tfg-n8n/workflows/`;
- diez JSON históricos y su manifiesto en `workflows_legacy/`;
- ausencia de `.env`, datasets, logs, `node_modules` y builds;
- pestaña **Actions** con el workflow `Validacion del repositorio` en verde;
- `CITATION.cff` reconocido por GitHub como información de citación;
- licencia mostrada correctamente cuando se haya añadido.

Verificar también desde la copia local:

```powershell
git remote -v
git status
git log -1 --oneline
```

## 6. Prueba desde un clon limpio

Realizar una última prueba en una carpeta distinta:

```powershell
Set-Location ..
git clone https://github.com/juamarcar8/tfg-grafos-gnn-anomalias.git TFG-verificacion
Set-Location TFG-verificacion

python -m compileall -q tfg-gnn/scripts
Set-Location tfg-gnn/reports_nvl
npm ci
npm audit
npm run build
```

La validación no requiere datos, credenciales, Neo4j ni n8n. Para probar el despliegue completo deben seguirse después las instrucciones de `docs/despliegue_reproducible.md`.

## 7. Publicación académica recomendada

Después de la aprobación de los tutores:

1. crear una etiqueta y una release, por ejemplo `v1.0.0`;
2. adjuntar la memoria solo si la universidad y sus derechos de distribución lo permiten;
3. archivar la release en Zenodo si se necesita un DOI para citar el software;
4. registrar en la memoria o anexos el commit y la release exactos utilizados.

No subir bases Neo4j, datos AIT redistribuidos, credenciales, webhooks ni artefactos que contengan información local sensible.
