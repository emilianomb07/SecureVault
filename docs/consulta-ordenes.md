# Consulta de ordenes y respaldos

El menu habilita Consultar ordenes para operador y autorizador. No requiere cargar
llaves privadas de firma. El auditor no tiene acceso a estas operaciones.

## Pantallas

`FXMLConsultarOrdenes` muestra identificador, solicitante, monto, beneficiario,
estado y fecha. El operador ve sus ordenes en todos los estados; el autorizador,
las pendientes. Actualizar solicita una lista nueva al servidor. La seleccion
habilita Ver detalle. Una lista vacia se presenta como resultado valido y un fallo
de conexion conserva la ultima lista consultada.

`FXMLDetalleOrden` muestra datos y descripcion de solo lectura, y los respaldos
con nombre, tipo y tamano. Abrir documento solicita su contenido al servidor y lo
abre en el visor del equipo. Volver a la lista conserva la ultima consulta; volver
al menu descarta esa cache. Autorizar y rechazar se describen en `resolucion-orden.md`.

Consulta, descarga, escritura y apertura se realizan fuera del hilo JavaFX. Los
botones de envio se bloquean durante su operacion; volver sigue disponible. Las
respuestas de pantallas descartadas se ignoran. Ante 401 se descartan sesion,
llaves y datos consultados y se regresa al login.

## Operaciones y formato

Se conservan el canal cifrado, las tramas y el formato `|` con Base64.

| Operacion | Cuerpo de solicitud |
|---|---|
| CONSULTAR_ORDENES | Base64(token) |
| OBTENER_DETALLE | Base64(token) seguido de Base64(idOrden), separados por `|` |
| OBTENER_DOCUMENTO | Base64(token) seguido de Base64(idDocumento), separados por `|` |

La lista devuelve la cantidad en Base64 seguida por un campo Base64 por orden.
Cada orden contiene seis campos Base64 separados por `|`: id, solicitante, monto,
beneficiario, estado y fecha. La fecha es epoch en milisegundos.

El detalle contiene campos Base64 de id, solicitante, monto, beneficiario,
descripcion, fecha, estado y cantidad de documentos. Despues incluye un campo
Base64 por respaldo, con id, nombre, tipo y tamano tambien codificados y separados
por `|`. El documento descargado devuelve nombre, tipo y contenido en Base64.

`DatosOrdenes` verifica cantidades, limites, UTF-8, tipos, estados e identificadores.
El detalle debe corresponder al id solicitado, y el respaldo a nombre, tipo y
tamano de la seleccion. La lista admite hasta 10000 registros como limite
defensivo de lectura; no se implementa paginacion en este incremento.

## Permisos del servidor

El servidor valida JWT y revocacion antes de despachar. La consulta filtra por
solicitante en el operador y por PENDIENTE en el autorizador. Para detalle y
documento, el operador debe ser propietario de la orden. El documento se autoriza
mediante su orden antes de cargar su contenido. El autorizador puede revisar
detalles y respaldos; las condiciones para resolver se siguen validando al resolver.

Un recurso inexistente responde 404, uno ajeno al operador 403 y una sesion
invalida 401. Se registran consultas y rechazos de acceso en la bitacora. No se
modifican esquema ni permisos de la base principal.

## Archivos temporales

`DocumentosTemporales` genera una carpeta propia bajo el directorio temporal
del usuario y nombres aleatorios. La extension procede solo del tipo permitido
(pdf, jpg o png), nunca del nombre recibido. Antes de guardar se comprueban
tamano, cabecera y coincidencia con el resumen consultado. No se abren otros tipos.

El archivo se elimina si falla su apertura. Al cerrar sesion, expirar o cerrar la
aplicacion, se intenta limpiar todos los respaldos generados en segundo plano.
Tambien se registran para eliminacion al terminar la JVM. Si el visor mantiene
un archivo bloqueado, el sistema puede impedir su eliminacion; la limpieza es
de mejor esfuerzo y no cierra aplicaciones del usuario.

## Verificacion

`verificar-consulta` comprueba formatos, respuestas invalidas, limites, temporales
y fallos de apertura. `verificar-sesion` prueba las pantallas, navegacion,
asincronia, seleccion, duplicados, errores y descarte de datos. Los visores se
sustituyen por un comportamiento controlado exclusivamente en test, sin abrir
aplicaciones ni controlar mouse o teclado.

`verificar-autenticacion` del servidor incluye consultas reales por cliente,
proxy y servidor contra MySQL aislado. Comprueba propiedad, respaldos ajenos,
filtrado de pendientes, rol auditor, revocacion y contenido recuperado.
