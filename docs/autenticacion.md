# Autenticacion del servidor

El acceso tiene dos operaciones, integradas con las pantallas del cliente.
Se reutilizan la conexion JDBC, las tablas existentes y el canal cifrado descrito en `protocolo.md`.

## Operaciones

| Operacion | Entrada | Respuesta de exito |
|---|---|---|
| `INICIAR_SESION` | Nombre de usuario y contrasena | 202 con una referencia JWT de MFA |
| `VERIFICAR_MFA` | Referencia de MFA y codigo | 200 con un JWT de acceso |
| `CERRAR_SESION` | JWT de acceso en UTF-8 | 200 con `SESION_CERRADA` |

`DatosSesion` define el mismo formato en cliente y servidor. El cuerpo viaja en
UTF-8 como dos campos Base64 separados por `|`:

```text
Base64(referencia)|Base64(secretoUtf8)
```

Para iniciar, la referencia es el usuario (hasta 50 caracteres, hasta 200 bytes UTF-8)
y el secreto es la contrasena (1 a 1024 caracteres). Para verificar, es la referencia
JWT (hasta 4096 bytes UTF-8) y un codigo de exactamente seis digitos ASCII.
No se admiten separadores adicionales y los buffers temporales del secreto se limpian
al terminar sin convertir el secreto en `String`.

La respuesta 202 lleva la referencia JWT como texto UTF-8. La respuesta 200 lleva
token, identidad, rol y expiracion con la codificacion de `sesion-cliente.md`.
El JWT de acceso contiene
`sub` (id del usuario), `username`, `rol`, `jti`, `iat`, `exp`, emisor y audiencia.
Todos estos datos proceden del servidor. El cliente no envia el rol deseado.
Las respuestas de error llevan el identificador de error como texto UTF-8:

| Estado | Identificador |
|---|---|
| 400 | `DATOS_INVALIDOS` |
| 401 | `CREDENCIALES_INVALIDAS`, `DESAFIO_INVALIDO`, `TOKEN_INVALIDO`, `TOKEN_EXPIRADO` o `TOKEN_REVOCADO` |
| 403 | `ROL_NO_AUTORIZADO` |
| 409 | `CODIGO_UTILIZADO` |
| 410 | `CODIGO_EXPIRADO` |
| 422 | `CODIGO_INCORRECTO` |
| 423 | `INTENTOS_AGOTADOS` |
| 503 | `CORREO_NO_DISPONIBLE` o `SERVICIO_NO_DISPONIBLE` |

## Contrasenas y codigos

Se utiliza PBKDF2-HMAC-SHA256 con 600000 iteraciones, salida de 32 bytes y sal
aleatoria de 16 bytes. Hash y sal se guardan en hexadecimal (64 y 32 caracteres),
sin modificar el esquema. La politica es fija para los registros de esta version;
no cambiar el costo sin planificar la actualizacion de los hashes existentes.
La comparacion usa `MessageDigest.isEqual`. Un usuario inexistente o con datos
provisionales tambien ejecuta la derivacion antes de devolver el mismo error generico.

El codigo se genera con `SecureRandom`, admite ceros iniciales y se almacena con
la misma derivacion y una sal nueva. La configuracion de ejemplo permite cinco
minutos y tres intentos. Las fechas de expiracion de BD son milisegundos desde epoch.

Cada solicitud con contrasena correcta crea un registro LOGIN independiente.
La referencia firmada contiene el id del usuario, el id de ese registro y su
expiracion. No se busca simplemente el ultimo codigo del usuario. Intentos
independientes pueden coexistir hasta expirar o consumirse. No hay reenvio automatico.
Si el envio de correo falla, su registro se marca como utilizado.

La verificacion bloquea el registro con `SELECT ... FOR UPDATE`. La actualizacion
de intentos o consumo y el evento de bitacora pertenecen a la misma transaccion.
Un fallo de bitacora revierte el consumo y no entrega token de acceso.

Se limpian los arreglos de contrasena y codigo, los mensajes descartados y los
buffers temporales. El cuerpo SMTP se construye en bytes sin convertir el codigo
en un String en el codigo de aplicacion. Las bibliotecas y la JVM pueden mantener
sus propias copias internas; no se promete borrado total de toda la memoria.

## Tokens

Se utiliza Auth0 java-jwt con algoritmo fijo HS256 y secreto aleatorio de al menos
32 bytes. Se exige firma, emisor `SecureVault`, audiencia, tipo y claims de tiempo
e identidad. La referencia usa tipo `DESAFIO_MFA` y audiencia `securevault-mfa`;
el acceso usa tipo `ACCESO` y audiencia `securevault-acceso`.
Los verificadores rechazan intercambiar ambos tipos. No basta decodificar el JWT.
El token de acceso dura cuatro minutos en la configuracion de ejemplo.

El cierre de sesion (`CERRAR_SESION`) verifica el JWT de acceso, registra su `jti`
en `tokens_revocados` y escribe el evento `CIERRE_SESION` en `bitacora_seguridad`
dentro de la misma transaccion. Las operaciones protegidas validan firma, expiracion,
revocacion y rol mediante `Despachador.autorizar` antes de ejecutarse.

## Configuracion local

El servidor necesita `SV_DB_PASSWORD`, `SV_ACCESS_KEY_ID`, `SV_PSK`,
`SV_JWT_SECRET`, `SV_SMTP_USER` y `SV_SMTP_PASSWORD`. JWT y PSK son secretos
independientes codificados en Base64. Las variables de entorno tienen prioridad
sobre el `.env` local. El secreto JWT es solo del servidor; no copiarlo al proxy.

`ConfiguracionInicial <directorio-nuevo>` genera las llaves RSA, la PSK y el
secreto JWT en archivos excluidos de Git. No sustituye configuraciones existentes.
Para una instalacion ya preparada se debe agregar un secreto JWT aleatorio sin
regenerar las llaves o la PSK que ya utilizan otros componentes.

Configurar el host SMTP, puerto y `smtp.seguridad` (`SSL` o `STARTTLS`). Para el
ejemplo, puerto 465 y `SSL`. STARTTLS es obligatorio cuando se selecciona ese modo;
se validan certificado y nombre del servidor, se usa TLS 1.2 y hay tiempos de espera.
Si el proveedor requiere una contrasena de aplicacion, usarla en la configuracion
local. No registrar secretos ni codigos en consola.

Los usuarios semilla todavia tienen hashes, sales y correos provisionales. Preparar
sus credenciales antes de intentar acceso real. La herramienta admite:

```text
ConfiguracionInicial contrasena <archivo-nuevo.properties.local>
```

Requiere una terminal con `System.console()` para capturar y confirmar sin eco.
Escribe solo `password_hash` y `password_salt`; no recibe contrasenas por argumentos,
no las imprime y no actualiza la BD. Un administrador aplica esos valores y el
correo correcto a la cuenta elegida. La aplicacion conserva SELECT sobre usuarios.
No volver a ejecutar el script que elimina la base de datos para preparar cuentas.

## Bitacora

Se registran rechazos de credenciales, envio de MFA, errores de correo, errores
de verificacion e inicios de sesion exitosos. No se guardan secretos ni tokens.
Para un actor desconocido, `id_usuario` es NULL. El hash inicial anterior son 64 ceros.

El hash SHA-256 utiliza una codificacion canonica big-endian: booleano indicando
si existe id de usuario, id como entero si existe, y luego fecha, actor, accion,
recurso, resultado, detalle y hash anterior. Cada texto usa longitud de 32 bits
y bytes UTF-8. Los registros se recorren por `id_evento` ascendente.

`Bitacora.transaccion` serializa y confirma las escrituras de este servidor para
evitar bifurcaciones de la cadena. Esta implementacion supone un solo proceso
servidor, como la arquitectura del proyecto. Los siguientes servicios deben usar
la misma entrada de transaccion al escribir eventos.

## Pruebas

Objetivo Ant del servidor: `verificar-autenticacion`, pasando
`-Dsecurevault.pruebas.config=<archivo.properties.local>`.
Se ejecuta con JDK 8. El archivo local debe contener:

```properties
bd.url=jdbc:mysql://127.0.0.1:PUERTO/securevault_pruebas?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC
bd.usuario=sv_mfa_pruebas
bd.password=VALOR_LOCAL
bd.admin.usuario=USUARIO_ADMINISTRATIVO_DE_PRUEBAS
bd.admin.password=VALOR_LOCAL
smtp.keystore=RUTA_AL_ALMACEN_DE_PRUEBAS
smtp.keystore.password=VALOR_LOCAL
```

Preparar una instancia local aislada de MySQL con el esquema actual y datos
iniciales, sustituyendo el nombre de base por `securevault_pruebas`. El usuario
`sv_mfa_pruebas` de localhost debe tener SELECT sobre usuarios y roles,
SELECT/INSERT/UPDATE sobre codigos_verificacion y SELECT/INSERT sobre bitacora_seguridad
y tokens_revocados.
El acceso administrativo se usa solo para crear/eliminar las cuentas de prueba,
forzar expiraciones y probar la denegacion de escritura en bitacora.
Las pruebas se niegan a usar otra base o un host remoto y requieren uso exclusivo
del esquema: al terminar limpian su bitacora y las cuentas/codigos/revocaciones creados.

El almacen JKS de pruebas contiene un certificado para localhost y 127.0.0.1,
su llave privada y la misma contrasena para almacen y llave. Se crea con `keytool`
localmente; nunca se publica. La JVM de pruebas confia en ese almacen unicamente
durante su ejecucion. Un receptor SMTP TLS local en el propio test comprueba el
envio real de la biblioteca sin transmitir mensajes a Internet. Otros escenarios
usan un envio controlado, sin clases de demostracion en la aplicacion.

Las pruebas cubren el flujo por cliente/proxy/servidor, credenciales, MFA, limites,
concurrencia, tipos de JWT, firma, limpieza, correo TLS y rollback ante fallo de
bitacora. No sustituyen la prueba de entrega al proveedor SMTP real.

Bibliotecas y hashes de descarga: `servidor/lib/DEPENDENCIAS.md`. Referencias:
[Auth0 java-jwt](https://github.com/auth0/java-jwt) y
[Eclipse Angus Mail](https://eclipse-ee4j.github.io/angus-mail/).
