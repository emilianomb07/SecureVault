# Bitacora de seguridad

CU07 permite al auditor consultar todos los registros existentes de
`bitacora_seguridad`, ordenados por `id_evento` ascendente. No modifica ni elimina
registros existentes. Cada consulta confirmada agrega su propio evento de seguridad.
CU07 no calcula ni repara hashes. CU08 permite
validar la integridad en el servidor y presentar el resultado de cada registro.

## Uso

Iniciar sesion como AUDITOR y seleccionar Bitacora en el menu. No requiere cargar
una llave privada de firma. La tabla muestra ID, fecha, usuario, accion, recurso
y resultado. Seleccionar una fila muestra todos sus datos, incluidos el detalle,
ID de usuario, fecha original y ambos hashes, en un area de solo lectura. La
columna Integridad comienza como Sin validar.

Actualizar consulta nuevamente y, si tiene exito, limpia los resultados de la
auditoria anterior. Mientras espera se bloquean Actualizar y Validar, pero se
puede seguir leyendo la lista previa o volver al menu. La lista vacia es un
resultado valido. Una consulta exitosa nueva limpia la seleccion y el detalle.
El evento de esa consulta se guarda despues de obtener los datos y aparece en
la siguiente actualizacion, sin provocar consultas automaticas.

Validar obtiene del servidor una lectura nueva de la cadena y reemplaza la tabla
con los registros realmente revisados. Cada fila indica Valido o Invalido. Al
seleccionar una fila invalida se muestra el motivo. El resumen presenta revisados,
validos e invalidos; si hay inconsistencias aparece una alerta en la pantalla.
Una cadena alterada es un resultado esperado, no un fallo del servicio. El caso
no repara registros ni ejecuta acciones adicionales sobre ellos.

Una falla conserva la ultima lista valida y permite reintentar. El mensaje 413
indica que no se recibio una lista nueva por exceso de tamano. Un 401 descarta
sesion y datos, y regresa al login. Al volver al menu, cerrar o expirar tambien
se limpian los datos de esta pantalla. Las respuestas tardias se descartan. Salir
de la pantalla no revierte una auditoria ya ejecutada por el servidor.

La red se ejecuta fuera del hilo JavaFX. La vista utiliza controles basicos y
namespace JavaFX 8.0.0 compatibles con Scene Builder 2.0. La consulta tiene una
pantalla unica y no incorpora filtros, exportacion ni paginacion.

## Responsabilidades

- `FXMLBitacoraController` presenta la tabla y el detalle; `SecureVaultCliente`
  coordina la navegacion, las tareas y la limpieza de sesion.
- `ServicioBitacora` del cliente usa `ConexionProxy` y traduce los errores.
- `Despachador` valida token, expiracion, revocacion y rol AUDITOR antes de consultar.
- `ServicioBitacora` del servidor obtiene los registros mediante `BitacoraDAO` y
  los codifica. Registra `CONSULTA_BITACORA` con el auditor autenticado, recurso
  `BITACORA`, resultado EXITO y detalle `REGISTROS:n`, en la misma transaccion.
  Para validar reutiliza `Bitacora.calcularHash` y registra la ejecucion.
  La cuenta existente tiene SELECT e INSERT; no necesita nuevos permisos.
- `RegistroBitacora` representa el evento en cada proyecto independiente.
  `ResultadoAuditoria` lo acompana con estado y motivo en memoria.
  `DatosBitacora` implementa ambos contratos, sin cambiar el esquema de BD.

El servidor consulta directamente la tabla de eventos, sin depender de una union
con usuarios. Se conservan los registros cuyo `id_usuario` sea nulo y los datos
originales del actor. No se agrega un filtro por usuario.

## Protocolo

Operaciones: `CONSULTAR_BITACORA` y `VALIDAR_BITACORA`. Ambas reciben
`Base64(token)`, sin otros campos, y exigen el rol AUDITOR en el servidor.

La respuesta 200 de consulta es `Base64(cantidad)` seguida de un campo Base64 por registro,
separados por `|`. Cada registro contiene diez campos Base64, tambien separados
por `|`, en este orden:

```text
idEvento|fechaEvento|idUsuario|usernameActor|accion|recurso|resultado|detalle|hashAnterior|hashActual
```

Los identificadores son texto decimal. `idEvento` es un entero largo; `idUsuario`
nulo se representa con un campo vacio antes de codificarlo. El resto es UTF-8.
El lector comprueba cantidad, campos, tipos, limites y orden ascendente de IDs.
No comprueba que los hashes sean hexadecimales ni que la fecha sea una fecha
valida: sus valores originales deben poder consultarse aun si estan alterados.
La vista da formato local a fechas validas y conserva el texto original si no
puede interpretarlo. Consultar exitosamente no demuestra integridad.

La respuesta 200 de validacion conserva cantidad y registros, pero cada fila
contiene doce campos: los diez anteriores mas `estadoIntegridad` y `motivo`,
tambien en Base64. Estado admite solo `VALIDO` o `INVALIDO`. El motivo debe estar
vacio para VALIDO y contener una explicacion para INVALIDO. El cliente comprueba
este contrato y no calcula hashes para decidir el resultado.

Antes de devolver la lista, el servidor comprueba el limite
`respuesta.maximo.bytes`, incluyendo el mensaje interno, ambas capas Base64,
IV, etiqueta GCM y prefijos del paquete cifrado. Si no cabe completa, responde
413 `BITACORA_DEMASIADO_GRANDE`. Nunca devuelve una lista recortada como completa.
Los limites menores que configure cliente o proxy siguen aplicando al transporte.
La comprobacion contempla la longitud del nombre de cada operacion. Si la
auditoria no cabe completa, no se registra como una ejecucion completada.

Los otros errores son 400 `DATOS_INVALIDOS`, 401 para token invalido, expirado o
revocado, 403 `ROL_NO_AUTORIZADO` y 503 `SERVICIO_NO_DISPONIBLE` si falla la consulta.
La respuesta sigue cifrada; el proxy conserva sus errores habituales. Si no se
puede guardar el evento de consulta o auditoria, se revierte su transaccion y se responde
503, sin devolver resultados como una ejecucion confirmada.

## Trazabilidad de accesos rechazados

Para las operaciones protegidas de ordenes y bitacora, `Despachador` registra
`ACCESO_RECHAZADO` antes de responder por token invalido, expirado o revocado
(401) o por rol no autorizado (403). El recurso es `OPERACION:nombre`, el
resultado RECHAZADO y el detalle un codigo fijo: TOKEN_INVALIDO, TOKEN_EXPIRADO,
TOKEN_REVOCADO o ROL_NO_AUTORIZADO.

En un 403, ID y actor proceden de la sesion ya verificada. En un 401 se guarda
ID nulo y actor DESCONOCIDO, sin extraer identidad del token rechazado. El evento
usa la funcion existente de encadenamiento; no contiene tokens, contrasenas,
codigos MFA ni el cuerpo de la solicitud. Si no se puede registrar, se responde
503 y la operacion protegida no se ejecuta. Inicio de sesion, MFA y cierre
conservan los registros que ya generan sus propios servicios.

Los cuerpos mal formados y los datos rechazados con 400 DATOS_INVALIDOS generan
`SOLICITUD_RECHAZADA`, recurso `OPERACION:nombre`, resultado RECHAZADO y detalle
DATOS_INVALIDOS. Se cubren inicio, verificacion y cierre de sesion, ordenes y
bitacora. Si la sesion ya fue verificada, se conserva su actor; si el formato
impidio verificarla, se registra ID nulo y DESCONOCIDO. No se guardan los campos
recibidos ni los mensajes de excepcion. Si falla el registro, se devuelve 503.

Los rechazos especificos de firma, orden resuelta y recursos inexistentes
conservan sus eventos de negocio y sus codigos, sin agregar un segundo evento
generico. La comprobacion tecnica COMPROBAR_CONEXION y los paquetes rechazados
antes de llegar al despachador conservan el tratamiento del protocolo.

## Comprobacion de integridad

En una transaccion coordinada por el bloqueo existente de `Bitacora`, el servidor
lee los registros en orden de ID y comprueba para cada uno:

1. SHA-256 de fecha original, ID de usuario nullable, actor, accion, recurso,
   resultado, detalle y hash anterior, usando la misma funcion que al insertar.
   Debe coincidir exactamente con `hash_actual`.
2. Su `hash_anterior` debe coincidir con el `hash_actual` almacenado del registro
   previo. Para el primero se exige el valor inicial de 64 ceros.

Un registro es valido solo si cumple ambas condiciones. Los IDs no necesitan
ser consecutivos. El analisis compara cada enlace con el hash guardado previo,
sin propagar automaticamente la invalidez de un registro a todos los siguientes.
Si solo cambia contenido, ese registro falla. Si se modifica su hash guardado,
puede fallar tambien el enlace siguiente. Si se altera contenido y se recalcula
su hash, la ruptura se senala en el registro siguiente.

Despues de preparar la respuesta completa se agrega `AUDITORIA_INTEGRIDAD`,
recurso `BITACORA`, actor autenticado y detalle `REVISADOS:n;INVALIDOS:m`.
Resultado es EXITO si no hay invalidos y ADVERTENCIA si los hay. Este evento se
agrega despues de la lectura revisada y aparece en la siguiente consulta. La
lectura, la comprobacion y el registro de la ejecucion se coordinan con los otros
escritores de la aplicacion. No se incluyen resultados de pantallas anteriores.

La comprobacion demuestra coherencia de la cadena almacenada. Sin una referencia
externa confiable no permite detectar una reescritura completa con todos los
hashes recalculados ni el recorte de su extremo final. No se incorpora ese
mecanismo externo en este proyecto.

## Pruebas

`verificar-bitacora` del cliente prueba el contrato con el codificador del
servidor, Unicode, separadores, saltos de linea, usuario nulo, IDs largos, lista
vacia, respuestas mal formadas y el limite exacto del paquete cifrado.

`verificar-auditoria` comprueba cadena integra, contenido alterado, hash actual
alterado, enlace roto, hash recalculado, origen incorrecto, cadena vacia, IDs con
saltos y sin orden, contrato por registro y limite del paquete cifrado.

`verificar-sesion` prueba los FXML reales con servicios controlados en test:
roles, carga, seleccion y detalle, duplicados, lista vacia, errores, respuesta
tardia, navegacion, expiracion y limpieza ante 401. Tambien comprueba validacion,
motivos, resumen, reemplazo de los datos revisados y limpieza al actualizar.
No controla el mouse ni el
teclado del usuario ni agrega clases de demostracion a la aplicacion.

`verificar-autenticacion` del servidor prueba el servicio real del cliente por
proxy y servidor contra MySQL aislado: compara todos los campos con la BD,
rechaza operador y autorizador, comprueba revocacion, preservacion de registros, campos
invalidos, exceso de tamano y fallo de SELECT. Incluye alteraciones reales de la
BD aislada, resultados por registro, registro de ejecucion, rollback si falla
INSERT y auditorias concurrentes. Tambien comprueba los eventos de consulta y
rechazo, identidad verificada, ausencia de tokens y bloqueo si no puede registrar.
Incluye solicitudes mal formadas, validaciones de dominio, documentos invalidos,
recursos inexistentes y ausencia de eventos duplicados al rechazar una firma.
La preparacion sigue
`autenticacion.md`; no se modifica la base principal.
