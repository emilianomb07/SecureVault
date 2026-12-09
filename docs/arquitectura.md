# Arquitectura y Diagramas de Diseño — SecureVault

Este documento reúne la arquitectura Zero-Trust de 4 capas de **SecureVault** y los
diagramas UML 2.5.1 generados con `onlyArchitect`, alineados con la implementación
actual de `cliente/`, `proxy/`, `servidor/` y `base-datos/`.

## 1. Arquitectura Zero-Trust de 4 Capas

![Arquitectura Zero-Trust de 4 Capas](diagramas/01_Arquitectura_4_Capas.png)

| Capa | Módulo | Responsabilidad clave |
|---|---|---|
| 1 | `cliente/` (JavaFX, JDK 8) | Teclado virtual MFA, `SecretoTemporal`, `LlavesLocales`, firma `SHA256withRSA`, cifrado híbrido (`ConexionProxy`) |
| 2 | `proxy/` (Consola, puerto `5000`) | Rate limiting (`LimitadorPeticiones` $\to$ `429`), límite 16 MiB (`413`), envoltorio M2M (`SobreHmac`) sin descifrar |
| 3 | `servidor/` (Core, puerto `6000`) | `ServidorTCP`, `ManejadorConexion`, `Despachador` (RBAC + revocación JWT), `ServicioSesion`, `ServicioOrdenes`, `ServicioBitacora`, `CifradoReposo`, `Bitacora` SHA-256 |
| 4 | `base-datos/` (MySQL 8) | 7 tablas InnoDB + usuario de menor privilegio `sv_core_app` (`SELECT/INSERT` en bitácora y documentos, sin `DELETE` ni `UPDATE` en bitácora) |

## 2. Diagrama de Casos de Uso (CU01 – CU08)

![Diagrama de Casos de Uso](diagramas/02_Casos_de_Uso_SecureVault.png)

## 3. Capa de Transporte y Autenticación M2M (`Trama` y `SobreHmac`)

![Diseño de Trama Anti-DoS](diagramas/06_Diseno_Trama_AntiDoS.png)

![Diseño de SobreHmac M2M](diagramas/07_Diseno_SobreHmac_M2M.png)

## 4. Flujos de Secuencia Principales

### CU01–CU02: Inicio de Sesión, MFA por Correo y Cierre de Sesión
![Secuencia CU01-CU02](diagramas/03_Secuencia_Login_MFA_CU00.png)

### CU04: Registro de Orden con Firma Digital y Cifrado en Reposo
![Secuencia CU04](diagramas/04_Secuencia_Registrar_Orden_CU02.png)

### CU06 y CU08: Resolución con MFA y Auditoría de Integridad SHA-256
![Secuencia CU06 y CU08](diagramas/05_Secuencia_Autorizacion_y_Auditoria.png)

### Catálogo Completo de los 25 Diagramas de Secuencia (1 por flujo)

| # | Caso de Uso / Excepción | Flujo | Diagrama |
|---|---|---|---|
| 1 | CU01 Iniciar sesión | Flujo principal (MFA) | [01_CU01_Iniciar_Sesion_Normal.png](diagramas/secuencias/01_CU01_Iniciar_Sesion_Normal.png) |
| 2 | CU01 Iniciar sesión | EX1: Contraseña incorrecta | [02_CU01_EX1_Contrasena_Incorrecta.png](diagramas/secuencias/02_CU01_EX1_Contrasena_Incorrecta.png) |
| 3 | CU01 Iniciar sesión | EX2: Código MFA incorrecto | [03_CU01_EX2_Codigo_Incorrecto.png](diagramas/secuencias/03_CU01_EX2_Codigo_Incorrecto.png) |
| 4 | CU01 Iniciar sesión | EX3: Código expirado o intentos agotados | [04_CU01_EX3_Codigo_Expirado_o_Agotado.png](diagramas/secuencias/04_CU01_EX3_Codigo_Expirado_o_Agotado.png) |
| 5 | CU02 Cerrar sesión | Flujo principal (revocación JWT) | [05_CU02_Cerrar_Sesion_Normal.png](diagramas/secuencias/05_CU02_Cerrar_Sesion_Normal.png) |
| 6 | CU03 Cargar llaves | Flujo principal | [06_CU03_Cargar_Llaves_Normal.png](diagramas/secuencias/06_CU03_Cargar_Llaves_Normal.png) |
| 7 | CU03 Cargar llaves | EX1: Error de carga o formato | [07_CU03_EX1_Error_Carga_Llave.png](diagramas/secuencias/07_CU03_EX1_Error_Carga_Llave.png) |
| 8 | CU04 Registrar orden | Flujo principal (firma + AES reposo) | [08_CU04_Registrar_Orden_Normal.png](diagramas/secuencias/08_CU04_Registrar_Orden_Normal.png) |
| 9 | CU04 Registrar orden | EX1: Datos inválidos | [09_CU04_EX1_Datos_Invalidos.png](diagramas/secuencias/09_CU04_EX1_Datos_Invalidos.png) |
| 10 | CU04 Registrar orden | EX2: Documentos inválidos | [10_CU04_EX2_Documentos_Invalidos.png](diagramas/secuencias/10_CU04_EX2_Documentos_Invalidos.png) |
| 11 | CU04 Registrar orden | EX3: Firma inválida | [11_CU04_EX3_Firma_Invalida.png](diagramas/secuencias/11_CU04_EX3_Firma_Invalida.png) |
| 12 | CU05 Consultar órdenes | Flujo principal (filtrado por rol) | [12_CU05_Consultar_Ordenes_Normal.png](diagramas/secuencias/12_CU05_Consultar_Ordenes_Normal.png) |
| 13 | CU06 Resolver orden | Flujo principal: Autorizar con MFA + firma | [13_CU06_Resolver_Orden_Autorizar_Normal.png](diagramas/secuencias/13_CU06_Resolver_Orden_Autorizar_Normal.png) |
| 14 | CU06 Resolver orden | FA1: Rechazar orden | [14_CU06_FA1_Rechazar_Orden.png](diagramas/secuencias/14_CU06_FA1_Rechazar_Orden.png) |
| 15 | CU06 Resolver orden | FA2: Ver documento de respaldo | [15_CU06_FA2_Ver_Documento_Respaldo.png](diagramas/secuencias/15_CU06_FA2_Ver_Documento_Respaldo.png) |
| 16 | CU06 Resolver orden | EX1: Firma del solicitante inválida | [16_CU06_EX1_Firma_Solicitante_Invalida.png](diagramas/secuencias/16_CU06_EX1_Firma_Solicitante_Invalida.png) |
| 17 | CU06 Resolver orden | EX2: Código de resolución inválido/expirado | [17_CU06_EX2_Codigo_Resolucion_Invalido.png](diagramas/secuencias/17_CU06_EX2_Codigo_Resolucion_Invalido.png) |
| 18 | CU06 Resolver orden | EX3: Firma del autorizador inválida | [18_CU06_EX3_Firma_Autorizador_Invalida.png](diagramas/secuencias/18_CU06_EX3_Firma_Autorizador_Invalida.png) |
| 19 | CU06 Resolver orden | EX4: Orden ya resuelta | [19_CU06_EX4_Orden_Ya_Resuelta.png](diagramas/secuencias/19_CU06_EX4_Orden_Ya_Resuelta.png) |
| 20 | CU07 Consultar bitácora | Flujo principal (solo lectura) | [20_CU07_Consultar_Bitacora_Normal.png](diagramas/secuencias/20_CU07_Consultar_Bitacora_Normal.png) |
| 21 | CU08 Auditoría | Flujo principal: Cadena íntegra | [21_CU08_Auditoria_Cadena_Integra.png](diagramas/secuencias/21_CU08_Auditoria_Cadena_Integra.png) |
| 22 | CU08 Auditoría | FA1: Ruptura de cadena (*tampering*) | [22_CU08_FA1_Ruptura_Cadena_Tampering.png](diagramas/secuencias/22_CU08_FA1_Ruptura_Cadena_Tampering.png) |
| 23 | Excepción común | EX-C1: Token inválido, expirado o revocado | [23_EXC1_Token_Invalido_Expirado_Revocado.png](diagramas/secuencias/23_EXC1_Token_Invalido_Expirado_Revocado.png) |
| 24 | Excepción común | EX-C2: Proxy rechaza (`413` / `429`) | [24_EXC2_Proxy_Rechaza_413_429.png](diagramas/secuencias/24_EXC2_Proxy_Rechaza_413_429.png) |
| 25 | Excepción común | EX-C3: Fallo en envío de correo SMTP | [25_EXC3_Fallo_Envio_Correo_SMTP.png](diagramas/secuencias/25_EXC3_Fallo_Envio_Correo_SMTP.png) |

## 5. Mapa Rápido de Clases y Métodos Clave del Servidor

| Paquete | Clase | Métodos clave |
|---|---|---|
| `red` | `ServidorTCP` / `ManejadorConexion` | `escuchar()`, `run()` (trama $\to$ HMAC $\to$ RSA/AES $\to$ `Despachador`) |
| `protocolo` | `Trama` / `SobreHmac` | `leer()`, `escribir()`, `armar()`, `abrir()` (`MessageDigest.isEqual`) |
| `protocolo` | `CifradoHibrido` / `Mensaje` | `abrirSolicitud()`, `responder()`, `codificar()`, `decodificar()` (`\|` + Base64) |
| `protocolo` | `Firmas` / `Llaves` | `cadenaOrden()`, `cadenaResolucion()`, `firmar()`, `verificar()`, `cargarPrivada()` |
| `operaciones` | `Despachador` | `atender()`, `autorizar(token, roles...)` (firma + expiración + `tokens_revocados` + RBAC) |
| `operaciones` | `ServicioSesion` | `iniciar()`, `verificar()`, `cerrarSesion()`, `validarAcceso()` |
| `operaciones` | `ServicioOrdenes` | `registrarOrden()`, `consultarOrdenes()`, `obtenerDetalle()`, `obtenerDocumento()`, `solicitarCodigoResolucion()`, `resolverOrden()` |
| `operaciones` | `ServicioBitacora` | `consultar()`, `validar()` |
| `seguridad` | `HashContrasena` / `JwtUtil` | `derivar()` (PBKDF2 600k), `verificar()`, `emitirDesafio()`, `emitirAcceso()`, `verificarAcceso()` |
| `seguridad` | `CifradoReposo` / `Bitacora` | `cifrar()`, `descifrar()` (AES-GCM), `transaccion()`, `registrar()`, `calcularHash()`, `validar()` |
