# Base de datos

El script [SecureVault-BD.sql](SecureVault-BD.sql) crea el esquema MySQL 8, las 7 tablas InnoDB,
los 3 roles, las 4 cuentas iniciales de demostración con hashes reales `PBKDF2WithHmacSHA256`
(600,000 iteraciones y sal aleatoria de 16 bytes) y el usuario de menor privilegio `sv_core_app`.

El script elimina y vuelve a crear `securevault_db`; está destinado a una instalación inicial.

## Cuentas de demostración incluidas

| Usuario | Rol | Correo MFA | Contraseña de demo |
|---|---|---|---|
| `operador01` | `OPERADOR` | `leninjhernandezr@gmail.com` | `Operador#2026` |
| `autorizador01` | `AUTORIZADOR` | `moralesbaiza1@gmail.com` | `Autorizador1#2026` |
| `autorizador02` | `AUTORIZADOR` | `leninjhernandezr+autorizador2@gmail.com` | `Autorizador2#2026` |
| `auditor01` | `AUDITOR` | `leninjhernandezr+auditor@gmail.com` | `Auditor#2026` |

Para rotar contraseñas o configurar cuentas adicionales, consultar [autenticación](../docs/autenticacion.md).
