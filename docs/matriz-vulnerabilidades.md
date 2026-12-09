# Matriz de Vulnerabilidades y Controles de Seguridad — SecureVault

Mapeo directo entre amenazas críticas (OWASP / STRIDE), mitigación implementada y
ubicación exacta en el código fuente del repositorio.

| ID | Amenaza / Vulnerabilidad | Riesgo | Mitigación implementada en SecureVault | Evidencia en código |
|---|---|---|---|---|
| **V-01** | **DoS por agotamiento de RAM (`readLine` / trama gigante)** | Crítico | Framing binario `[int 4B][N bytes]`; rechaza `N < 0 \|\| N > max` **antes** de `new byte[N]` (16 MiB en Proxy $\to$ `413`, 22 MiB en Servidor). | `Trama.leer()`, `ManejadorConexion` (Proxy y Servidor) |
| **V-02** | **Inundación de peticiones / fuerza bruta de red (DoS)** | Alto | Rate limiting por IP (`5 req/s`) con respuesta `PROXY\|429`, pool acotado (`16` hilos + `16` en cola) y timeouts TCP (`5s` / `10s` / `30s`). | `LimitadorPeticiones.permitir()`, `SecureVaultProxy`, `ServidorTCP` |
| **V-03** | **Acceso directo al Servidor Core sin pasar por Proxy (Bypass)** | Crítico | Autenticación máquina a máquina con `SobreHmac` (`AccessKeyId\|B64(paquete)\|B64(HmacSHA256)`) y cierre silencioso sin responder ante fallo. | `SobreHmac.armar()`, `SobreHmac.abrir()`, `ManejadorConexion` |
| **V-04** | **Ataque de temporización (*Timing Attack*) en HMAC / contraseñas** | Medio | Comparación en tiempo constante con `MessageDigest.isEqual` en `AccessKeyId`, `HMAC`, contraseñas PBKDF2 y códigos MFA. | `SobreHmac.abrir()`, `HashContrasena.verificar()` |
| **V-05** | **Intercepción o modificación de tráfico (*Sniffing / MITM*)** | Crítico | Cifrado híbrido extremo a extremo: RSA-2048 OAEP (SHA-256 + MGF1-SHA-256) + AES-128-GCM con IV aleatorio de 12 B, tag de 128 b y AAD de dirección (`SOLICITUD` / `CIFRADA`). | `CifradoHibrido`, `ConexionProxy` |
| **V-06** | **Keylogger físico en captura de OTP MFA** | Alto | Teclado virtual JavaFX con distribución aleatoria de dígitos en cada pantalla y limpieza inmediata en memoria (`char[]` + `Arrays.fill`). | `FXMLTecladoMFAController`, `SecretoTemporal` |
| **V-07** | **Robo de credenciales en BD (Diccionario / Rainbow Tables)** | Crítico | `PBKDF2WithHmacSHA256` con **600,000 iteraciones**, sal aleatoria de 16 bytes por usuario y verificación dummy si el usuario no existe (evita enumeración). | `HashContrasena.derivar()`, `ServicioSesion.iniciar()` |
| **V-08** | **Suplantación de identidad o reuso de JWT tras logout** | Crítico | JWT HS256 con emisor, audiencia y tipo estrictos (`DESAFIO_MFA` vs. `ACCESO`), expiración corta (4 min) y tabla `tokens_revocados` verificada en cada petición. | `JwtUtil`, `TokenRevocadoDAO`, `Despachador.autorizar()` |
| **V-09** | **Escalamiento de privilegios / manipulación de rol en cliente** | Crítico | El rol se extrae únicamente del JWT firmado por el servidor; `Despachador.autorizar(token, roles...)` valida rol antes de ejecutar cualquier operación (`403`). | `Despachador.autorizar()`, `ServicioOrdenes`, `ServicioBitacora` |
| **V-10** | **Auto-autorización de órdenes (violación de segregación de funciones)** | Crítico | Doble barrera: validación explícita en `ServicioOrdenes` (`403 AUTOAUTORIZACION_PROHIBIDA`) y restricción `CHECK (id_autorizador <> id_solicitante)` en MySQL. | `ServicioOrdenes`, `SecureVault-BD.sql` (`chk_segregacion_funciones`) |
| **V-11** | **Repudio de órdenes o alteración de montos firmados** | Crítico | Firma digital `SHA256withRSA` sobre cadena canónica `ORDEN\|...` y `RESOLUCION\|...`; el servidor verifica la firma del operador al registrar y al autorizar. | `Firmas.cadenaOrden()`, `Firmas.verificar()`, `ServicioOrdenes` |
| **V-12** | **Inyección SQL (SQLi)** | Crítico | 100 % de consultas mediante `PreparedStatement` parametrizado y validación previa con primitivas de dominio inmutables. | `UsuarioDAO`, `OrdenDAO`, `DocumentoDAO`, `CodigoDAO`, `BitacoraDAO`, `TokenRevocadoDAO` |
| **V-13** | **Carga de archivos maliciosos / *Path Traversal*** | Alto | `DocumentoRespaldo` bloquea `/`, `\`, `..`, limita a 2 MiB (reforzado con `CHECK` en BD) y valida **magic bytes** reales (`%PDF-`, `FF D8 FF`, `89 50 4E 47`). | `DocumentoRespaldo.java`, `SecureVault-BD.sql` |
| **V-14** | **Exposición de datos financieros en reposo en la BD** | Alto | Cifrado en reposo `AES/GCM/NoPadding` (`SV_AES_REPOSO`, IV aleatorio por campo) sobre `monto_cifrado` y `beneficiario_cifrado`. | `CifradoReposo.java`, `ServicioOrdenes` |
| **V-15** | **Alteración o borrado de bitácora (*Tampering*)** | Crítico | Cadena criptográfica SHA-256 (`hash_anterior` $\to$ `hash_actual`), menor privilegio en MySQL (`sv_core_app` sin `UPDATE`/`DELETE` en `bitacora_seguridad`) y auditoría fila por fila. | `Bitacora.calcularHash()`, `Bitacora.validar()`, `SecureVault-BD.sql` |
| **V-16** | **Fuga de secretos en repositorio Git** | Alto | `.gitignore` excluye `.env`, `*.properties.local`, `*.key`, `*.pem`, `*.jks`; las llaves y secretos se cargan por variables de entorno / `.env` local. | `.gitignore`, `Configuracion.java`, `ConfiguracionInicial.java` |

## Riesgos residuales documentados

1. **Cierre de sesión sin conectividad:** si el cliente pierde conexión durante `CERRAR_SESION`, descarta la sesión local de inmediato, pero el JWT permanece vigente en el servidor hasta su expiración corta (4 minutos).
2. **Copias temporales en la JVM:** aunque la aplicación sobrescribe arreglos `char[]` y `byte[]` con `Arrays.fill`, las bibliotecas externas o el recolector de basura de la JVM pueden retener copias transitorias en memoria.
3. **Un solo proceso servidor para la cadena de bitácora:** `Bitacora.transaccion` serializa escrituras mediante un monitor en memoria (`BLOQUEO`), adecuado para el despliegue de un servidor central único.
