# SecureVault

Plataforma distribuida de gestión y autorización de órdenes financieras críticas diseñada bajo principios de **Confianza Cero (Zero-Trust)** y seguridad nativa (*baked-in*).

**Arquitectura de 4 capas:** `SecureVault-Cliente (JavaFX)` → `SecureVault-Proxy (:5000)` → `SecureVault-Servidor (:6000)` → `MySQL 8`

## Requisitos

- **Java JDK 8 con JavaFX incluido** (ej. Oracle JDK `1.8.0_202`) y **Apache NetBeans** (o `ant` desde terminal).
- **MySQL 8.0.16+** (requerido para restricciones `CHECK` del esquema).
- **OpenSSL** (para generar los pares de llaves RSA-2048 de usuarios y claves simétricas).
- Cuenta de correo con **SMTP TLS** (ej. Gmail con contraseña de aplicación) para el envío de códigos MFA.

---

## Guía de instalación y puesta en marcha desde cero

### 1. Crear la base de datos y el usuario de menor privilegio

Importa el script [base-datos/SecureVault-BD.sql](base-datos/SecureVault-BD.sql) con una cuenta administrativa de MySQL:

```bash
mysql -u root -p < base-datos/SecureVault-BD.sql
```

Esto crea las 7 tablas (`roles`, `usuarios`, `ordenes`, `documentos`, `codigos_verificacion`, `tokens_revocados`, `bitacora_seguridad`), el usuario JDBC `sv_core_app` (sin `UPDATE` ni `DELETE` en `bitacora_seguridad`) y las 4 cuentas de demostración con hashes PBKDF2-HMAC-SHA256 reales:

| Usuario | Contraseña de demostración | Rol | Requiere llave `.key` |
|---|---|---|---|
| `operador01` | `Operador#2026` | `OPERADOR` | Sí |
| `autorizador01` | `Autorizador1#2026` | `AUTORIZADOR` | Sí |
| `autorizador02` | `Autorizador2#2026` | `AUTORIZADOR` | Sí |
| `auditor01` | `Auditor#2026` | `AUDITOR` | No |

> **Nota:** Si deseas recibir los códigos MFA en tus propios correos, actualiza la columna `correo` en la tabla `usuarios` con acceso administrativo. Para generar nuevos hashes PBKDF2 con sal aleatoria, ejecuta `ConfiguracionInicial contrasena nuevo_hash.properties.local`.

---

### 2. Generar las llaves del servidor y los secretos de comunicación (M2M + JWT)

Compila `servidor` y ejecuta `ConfiguracionInicial` indicando un directorio nuevo (por ejemplo `llaves-init`):

```bash
cd servidor
ant compile
java -cp build/classes securevault.servidor.herramientas.ConfiguracionInicial ../llaves-init
```

Esto genera automáticamente dentro de `llaves-init/`:
- `servidor.key` (llave privada RSA-2048 del servidor → copiar a `servidor/`).
- `servidor-publica.key` (llave pública RSA-2048 del servidor → copiar a cada carpeta `cliente/`).
- `.env` con `SV_ACCESS_KEY_ID`, `SV_PSK` (32 bytes Base64) y `SV_JWT_SECRET` (32 bytes Base64).

Genera además la llave `AES-128` para cifrado en reposo (`SV_AES_REPOSO`, **exactamente 16 bytes en Base64**):

```bash
openssl rand -base64 16
```

---

### 3. Generar las llaves RSA-2048 de cada usuario firmante (`operador01`, `autorizador01`, `autorizador02`)

Por cada usuario que firma órdenes o resoluciones, genera su llave privada en formato **DER** y extrae su llave pública en **DER + Base64**:

```bash
# Ejemplo para operador01 (repetir para autorizador01 y autorizador02)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER -out operador01.key
openssl pkey -inform DER -in operador01.key -pubout -outform DER | base64 -w 0; echo
```

- Copia la **cadena Base64 pública** en `servidor/servidor.properties.local` (`llave.publica.operador01=...`, `llave.publica.autorizador01=...`, `llave.publica.autorizador02=...`).
- Entrega el archivo **`.key` privado** únicamente al equipo local del usuario correspondiente (nombrado `usuario.key` dentro de su carpeta `cliente/`, nunca en el servidor ni en Git).

---

### 4. Configurar `.env` y `*.properties.local` en cada módulo

*(Todos los archivos `.env`, `*.properties.local` y `*.key` están protegidos por `.gitignore` y nunca deben subirse al repositorio.)*

#### A) `servidor/`
1. Copia `servidor/servidor.properties.example` a `servidor/servidor.properties.local` y ajusta `ip.escucha`, `bd.url` y las llaves públicas `llave.publica.*`.
2. Coloca `servidor.key` dentro de `servidor/`.
3. Crea `servidor/.env` con las 7 variables obligatorias:

```dotenv
SV_ACCESS_KEY_ID=<valor generado por ConfiguracionInicial>
SV_PSK=<valor Base64 >= 32 bytes generado por ConfiguracionInicial>
SV_JWT_SECRET=<valor Base64 >= 32 bytes generado por ConfiguracionInicial>
SV_AES_REPOSO=<valor Base64 de 16 bytes generado con openssl rand -base64 16>
SV_DB_PASSWORD=<contrasena del usuario sv_core_app>
SV_SMTP_USER=<correo remitente SMTP>
SV_SMTP_PASSWORD=<contrasena de aplicacion SMTP>
```

#### B) `proxy/`
1. Copia `proxy/proxy.properties.example` a `proxy/proxy.properties.local` y apunta `servidor.ip` y `servidor.puerto` (`6000`) hacia el host donde corre el servidor.
2. Crea `proxy/.env` con exactamente los mismos `SV_ACCESS_KEY_ID` y `SV_PSK` del servidor:

```dotenv
SV_ACCESS_KEY_ID=<mismo valor que en servidor/.env>
SV_PSK=<mismo valor que en servidor/.env>
```

#### C) `cliente/`
1. Copia `cliente/cliente.properties.example` a `cliente/cliente.properties.local` y configura `proxy.host` y `proxy.puerto` (`5000`).
2. Coloca `servidor-publica.key` y la llave privada local del usuario (`usuario.key`) dentro de `cliente/`. *(El rol `auditor01` solo necesita `servidor-publica.key`.)*

---

### 5. Ejecutar los tres proyectos

Abre cada carpeta (`servidor`, `proxy`, `cliente`) por separado en Apache NetBeans (configurados con JDK 8) o ejecútalos en este orden desde terminal:

```bash
# 1. Servidor Central (escucha en :6000 y verifica conexion a MySQL)
cd servidor && ant run

# 2. Proxy / Firewall (escucha en :5000 y reenvia firmado con HMAC al servidor)
cd proxy && ant run

# 3. Cliente Visual JavaFX (se conecta unicamente al proxy en :5000)
cd cliente && ant run
```

---

## Pruebas automatizadas y pruebas controladas de seguridad

### Suites automatizadas (JDK 8)
Desde cada módulo en NetBeans (`Run File`) o Ant pueden ejecutarse las suites incluidas:
- `proxy`: `ComunicacionSeguraTest` (trama normal, rechazo `413` por 20 MB, ráfaga `429`).
- `servidor`: `ComunicacionSeguraTest`, `RevocacionSesionTest`, `FirmasReposoDominioTest`, `ConsultaOrdenTest`, `ResolucionOrdenTest`, `ConsultaBitacoraTest`, `AuditoriaBitacoraTest` y `ConexionBDTest`.

### Simulador controlado de tampering en BD (`PS-02`, `PS-03` y menor privilegio)
El script [pruebas-seguridad/simular_tampering_bd.sh](pruebas-seguridad/simular_tampering_bd.sh) permite reproducir de forma segura y reversible los ataques controlados sobre MySQL:
1. **PS-02:** Modifica directamente un registro en `bitacora_seguridad`, pausa para comprobar la alerta de ruptura `SHA-256` en el módulo Auditor y restaura el registro original.
2. **PS-03:** Altera 1 carácter de `firma_solicitante` en una orden `PENDIENTE`, pausa para comprobar el rechazo `FIRMA_SOLICITANTE_INVALIDA` y restaura la firma original.
3. **Menor privilegio:** Ejecuta `UPDATE bitacora_seguridad` usando `sv_core_app` para confirmar el bloqueo `ERROR 1142` de MySQL.

```bash
./pruebas-seguridad/simular_tampering_bd.sh
# Si usas el cliente de MariaDB contra MySQL 8:
SV_MYSQL_SSL_OPT=--skip-ssl ./pruebas-seguridad/simular_tampering_bd.sh
```

---

## Documentación técnica en el repositorio

- [Arquitectura y diagramas UML](docs/arquitectura.md)
- [Protocolo de comunicación y cifrado híbrido](docs/protocolo.md)
- [Autenticación, MFA y sesiones JWT](docs/autenticacion.md)
- [Bitácora encadenada SHA-256 y auditoría](docs/bitacora.md)
- [Matriz de vulnerabilidades y riesgos (OWASP)](docs/matriz-vulnerabilidades.md)
- [Protocolo de pruebas de seguridad](docs/protocolo-pruebas.md)
- [Base de datos y privilegios mínimos](base-datos/README.md)
