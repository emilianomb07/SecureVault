# Consulta de bitacora

CU07 permite al auditor consultar todos los registros existentes de
`bitacora_seguridad`, ordenados por `id_evento` ascendente. No modifica registros,
no agrega un evento por cada consulta y no calcula ni repara hashes. La validacion
de integridad corresponde a CU08 y queda pendiente.

## Uso

Iniciar sesion como AUDITOR y seleccionar Bitacora en el menu. No requiere cargar
una llave privada de firma. La tabla muestra ID, fecha, usuario, accion, recurso
y resultado. Seleccionar una fila muestra todos sus datos, incluidos el detalle,
ID de usuario, fecha original y ambos hashes, en un area de solo lectura.

Actualizar consulta nuevamente. Mientras espera se bloquea ese boton, pero se
puede seguir leyendo la lista previa o volver al menu. La lista vacia es un
resultado valido. Una consulta exitosa nueva limpia la seleccion y el detalle.

Una falla conserva la ultima lista valida y permite reintentar. El mensaje 413
indica que no se recibio una lista nueva por exceso de tamano. Un 401 descarta
sesion y datos, y regresa al login. Al volver al menu, cerrar o expirar tambien
se limpian los datos de esta pantalla. Las respuestas tardias se descartan.

La red se ejecuta fuera del hilo JavaFX. La vista utiliza controles basicos y
namespace JavaFX 8.0.0 compatibles con Scene Builder 2.0. La consulta tiene una
pantalla unica y no incorpora filtros, exportacion ni paginacion.

## Responsabilidades

- `FXMLBitacoraController` presenta la tabla y el detalle; `SecureVaultCliente`
  coordina la navegacion, las tareas y la limpieza de sesion.
- `ServicioBitacora` del cliente usa `ConexionProxy` y traduce los errores.
- `Despachador` valida token, expiracion, revocacion y rol AUDITOR antes de consultar.
- `ServicioBitacora` del servidor obtiene los registros mediante `BitacoraDAO` y
  los codifica. La cuenta existente necesita solo SELECT para esta consulta.
- `RegistroBitacora` representa el evento en cada proyecto independiente.
  `DatosBitacora` implementa el contrato en ambos extremos.

El servidor consulta directamente la tabla de eventos, sin depender de una union
con usuarios. Se conservan los registros cuyo `id_usuario` sea nulo y los datos
originales del actor. No se agrega un filtro por usuario.

## Protocolo

Operacion: `CONSULTAR_BITACORA`. Solicitud: `Base64(token)`, sin otros campos.

Respuesta 200: `Base64(cantidad)` seguida de un campo Base64 por registro,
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

Antes de devolver la lista, el servidor comprueba el limite
`respuesta.maximo.bytes`, incluyendo el mensaje interno, ambas capas Base64,
IV, etiqueta GCM y prefijos del paquete cifrado. Si no cabe completa, responde
413 `BITACORA_DEMASIADO_GRANDE`. Nunca devuelve una lista recortada como completa.
Los limites menores que configure cliente o proxy siguen aplicando al transporte.

Los otros errores son 400 `DATOS_INVALIDOS`, 401 para token invalido, expirado o
revocado, 403 `ROL_NO_AUTORIZADO` y 503 `SERVICIO_NO_DISPONIBLE` si falla la consulta.
La respuesta sigue cifrada; el proxy conserva sus errores habituales.

## Pruebas

`verificar-bitacora` del cliente prueba el contrato con el codificador del
servidor, Unicode, separadores, saltos de linea, usuario nulo, IDs largos, lista
vacia, respuestas mal formadas y el limite exacto del paquete cifrado.

`verificar-sesion` prueba los FXML reales con servicios controlados en test:
roles, carga, seleccion y detalle, duplicados, lista vacia, errores, respuesta
tardia, navegacion, expiracion y limpieza ante 401. No controla el mouse ni el
teclado del usuario ni agrega clases de demostracion a la aplicacion.

`verificar-autenticacion` del servidor prueba el servicio real del cliente por
proxy y servidor contra MySQL aislado: compara todos los campos con la BD,
rechaza operador y autorizador, comprueba revocacion, solo lectura, campos
invalidos, exceso de tamano y fallo de SELECT. La preparacion sigue
`autenticacion.md`; no se modifica la base principal.
