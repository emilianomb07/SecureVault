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
