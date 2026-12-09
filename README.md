# SecureVault

Sistema académico de gestión y autorización de órdenes financieras críticas.

Arquitectura: cliente JavaFX → proxy → servidor → MySQL.

## Requisitos

Apache NetBeans y JDK 8 con JavaFX incluido. En NetBeans, abrir por separado las carpetas `cliente`, `proxy` y `servidor`, seleccionar JDK 8 en las propiedades de cada proyecto y ejecutar.

## Estado actual

Incluye inicio de sesión con MFA, cierre de sesión, carga de llaves, registro,
consulta y resolución de órdenes, consulta de bitácora y auditoría de integridad
con resultados por registro.

Preparación y funcionamiento: [arquitectura y diagramas](docs/arquitectura.md),
[protocolo](docs/protocolo.md), [autenticación](docs/autenticacion.md),
[bitácora](docs/bitacora.md), [matriz de vulnerabilidades](docs/matriz-vulnerabilidades.md)
y [protocolo de pruebas](docs/protocolo-pruebas.md).
