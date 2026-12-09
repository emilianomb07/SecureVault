# Protocolo de Pruebas de Seguridad y Evidencias — SecureVault

Guía estructurada de pruebas funcionales y de seguridad ejecutadas sobre los 3 módulos
(`SecureVault-Cliente`, `SecureVault-Proxy`, `SecureVault-Servidor`) y MySQL 8.

## 1. Suite de pruebas automatizadas (JDK 8)

| Suite | Ubicación | Casos cubiertos | Resultado |
|---|---|---|---|
| `ComunicacionSeguraTest` | `cliente/test/.../ComunicacionSeguraTest.java` | Cifrado RSA+AES-GCM, AAD, HMAC M2M, tramas gigantes (`413`), rate limit (`429`), cierre silencioso (`500`) | 26 / 26 PASS |
| `RevocacionSesionTest` | `servidor/test/.../RevocacionSesionTest.java` | Emisión/verificación JWT, bloqueo de intercambio `DESAFIO_MFA` $\to$ `ACCESO`, firma alterada, `DatosSesion` con `\|` | 5 / 5 PASS |
| `FirmasReposoDominioTest` | `servidor/test/.../FirmasReposoDominioTest.java` | `SHA256withRSA` (`ORDEN` / `RESOLUCION`), `CifradoReposo` AES-GCM, 7 primitivas de dominio, magic bytes PDF/JPG/PNG | 4 / 4 bloques PASS |
| `ConsultaOrdenTest` | `cliente/test/.../ConsultaOrdenTest.java` | Consulta de órdenes por rol, detalle y descarga segura de documentos | 21 / 21 PASS |
| `ResolucionOrdenTest` | `cliente/test/.../ResolucionOrdenTest.java` | Resolución `AUTORIZAR` / `RECHAZAR`, MFA y firma digital | 31 / 31 PASS |
| `ConsultaBitacoraTest` | `cliente/test/.../ConsultaBitacoraTest.java` | Consulta de bitácora para rol `AUDITOR` y formato `\|` + Base64 | 29 / 29 PASS |
| `AuditoriaBitacoraTest` | `cliente/test/.../AuditoriaBitacoraTest.java` | Verificación de cadena SHA-256 íntegra y detección de ruptura (*tampering*) | 24 / 24 PASS |
| `ConexionBDTest` | `servidor/test/.../ConexionBDTest.java` | Singleton JDBC, tablas semilla y verificación de menor privilegio (`ERROR 1142` en `DELETE`/`UPDATE` prohibidos) | 7 / 7 PASS |

## 2. Pruebas en vivo (escenarios para capturas de evidencia)

| ID | Escenario | Pasos de ejecución | Resultado esperado | Evidencia (captura) |
|---|---|---|---|---|
| **P-01** | **Login + MFA real (CU01)** | Ingresar `operador01` / `Operador#2026` en JavaFX $\to$ recibir correo Gmail $\to$ ingresar OTP en teclado virtual. | Acceso concedido al Menú Principal (`OPERADOR`); logs en Proxy, Servidor y `bitacora_seguridad`. | *[Insertar captura]* |
| **P-02** | **Cierre de sesión y revocación (CU02)** | Pulsar *Cerrar sesión* $\to$ verificar fila en `tokens_revocados` y rechazo `401 TOKEN_REVOCADO` al reusar el JWT. | Sesión cerrada, `jti` registrado en BD, reuso rechazado. | *[Insertar captura]* |
| **P-03** | **Bloqueo DoS y Rate Limit en Proxy (EX-C2)** | Ejecutar `ClienteFalso` contra el Proxy real (`5000`): trama de 20 MiB + ráfaga de 10 peticiones. | Proxy responde `413` y `429` sin saturar al Servidor Core. | *[Insertar captura]* |
| **P-04** | **Registro de orden con firma y cifrado en reposo (CU04)** | Cargar `usuario.key` (`operador01`), registrar orden con PDF real $\to$ consultar tabla `ordenes` en MySQL. | `monto_cifrado` y `beneficiario_cifrado` almacenados en Base64/AES-GCM ilegibles; PDF guardado en `documentos`. | *[Insertar captura]* |
| **P-05** | **Menor privilegio en BD (`sv_core_app`)** | Intentar `DELETE FROM ordenes` o `UPDATE bitacora_seguridad` conectado como `sv_core_app`. | MySQL rechaza con `ERROR 1142 (42000): command denied`. | *[Insertar captura]* |
| **P-06** | **Resolución con MFA y firma digital (CU06)** | Entrar como `autorizador01`, descargar PDF, solicitar código MFA de resolución y autorizar firmando con `usuario.key`. | Estado cambia a `AUTORIZADA`, firma guardada y registrada en bitácora. | *[Insertar captura]* |
| **P-07** | **Detección de *Tampering* en bitácora (CU08)** | 1) Entrar como `auditor01` $\to$ *Validar* (todo válido). 2) Como `sv_admin`: `UPDATE bitacora_seguridad SET detalle='ALTERADO' WHERE id_evento=1;`. 3) Volver a pulsar *Validar*. | El sistema alerta ruptura de integridad y señala exactamente el `id_evento` alterado. | *[Insertar captura]* |
