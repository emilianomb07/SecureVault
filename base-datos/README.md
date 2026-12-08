# Base de datos

El script [SecureVault-BD.sql](SecureVault-BD.sql) crea el esquema MySQL, las tablas,
los roles, las cuentas iniciales y el usuario restringido de conexión.

El script elimina y vuelve a crear `securevault_db`; está destinado a una
instalación inicial. Los valores `CAMBIAR_...` deben prepararse antes de usarlo.
Configuración de cuentas y credenciales: [autenticación](../docs/autenticacion.md).
