# SecureVault

Sistema académico de gestión y autorización de órdenes financieras críticas.

Arquitectura: cliente JavaFX → proxy → servidor → MySQL.

## Requisitos

Apache NetBeans y JDK 8 con JavaFX incluido. En NetBeans, abrir por separado las carpetas `cliente`, `proxy` y `servidor`, seleccionar JDK 8 en las propiedades de cada proyecto y ejecutar.

## Estado actual

Incluye inicio de sesión con MFA, cierre de sesión, carga de llaves, registro,
consulta y resolución de órdenes, y consulta de la bitácora para el auditor.
La auditoría de integridad está pendiente.

Preparación y funcionamiento: [protocolo](docs/protocolo.md),
[autenticación](docs/autenticacion.md) y [bitácora](docs/bitacora.md).
