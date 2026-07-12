# Seguridad del repositorio

- Las credenciales se configuran en `.env` o en los gestores de credenciales de n8n y Podman.
- `.env` nunca debe versionarse; `.env.example` contiene únicamente marcadores.
- No deben publicarse webhooks de Discord, tokens, contraseñas, claves privadas ni exports de credenciales n8n.
- Los informes HTML y JSON deben generarse sin credenciales y sin conexión directa desde el navegador a Neo4j.
- Los archivos `.pt` incluidos pertenecen al proyecto y solo deben cargarse desde una copia confiable del repositorio.

Si una credencial se publica por error, debe revocarse y sustituirse; eliminarla únicamente del último commit no basta si ya existe en el historial remoto.
