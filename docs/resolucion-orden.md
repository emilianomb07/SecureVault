# Resolucion de ordenes

Desde el detalle de una orden pendiente, el autorizador puede Autorizar o
Rechazar. Debe cargar su llave desde el menu. El cliente oculta estas opciones
al operador y bloquea una orden propia; el servidor vuelve a comprobar rol,
sesion, propietario y estado antes de aceptar la resolucion.

## Recorrido

1. Revisar datos y documentos, elegir la decision y confirmar el resumen de la
   orden. Seguir revisando cancela esta seleccion sin enviar solicitudes.
2. Confirmar y solicitar codigo envia `SOLICITAR_CODIGO_RESOLUCION`. El servidor
   genera un codigo de seis digitos, conserva su hash y lo envia por correo al
   autorizador. Se vincula a usuario, orden y decision.
3. La pantalla MFA existente muestra la decision y el identificador. La captura
   se realiza con el teclado virtual y se entrega como `SecretoTemporal` de un
   solo uso. El codigo no se convierte en String en el cliente ni en la lectura
   de la solicitud del servidor; sus arreglos se limpian tras utilizarlos.
4. Confirmar firma la resolucion con la llave privada cargada y envia
   `RESOLVER_ORDEN`. Se bloquean confirmar y cancelar durante el envio.
5. El servidor comprueba la firma del autorizador y el codigo. Al autorizar
   comprueba tambien la firma del solicitante, tanto al pedir MFA como al
   resolver. Rechazar conserva la decision discrecional del supervisor y no
   exige una firma valida del solicitante.
6. En una transaccion se consume el codigo, se guarda estado, autorizador,
   fecha y firma, y se registra el evento en la bitacora encadenada. El cliente
   presenta la confirmacion y consulta nuevamente las ordenes pendientes.

Cancelar antes de enviar la resolucion vuelve al mismo detalle, sin resolver
la orden. El codigo del servidor queda sujeto a expiracion. Si se solicita otro
para el mismo usuario, orden y decision, solo se consulta el mas reciente.

## Formato y firma

Se conserva el canal cifrado y el formato de texto con `|`. Cada campo se
codifica individualmente en Base64, en estos ordenes:

| Operacion | Campos |
|---|---|
| SOLICITAR_CODIGO_RESOLUCION | token, idOrden, decision |
| RESOLVER_ORDEN | token, idOrden, decision, fecha, codigo, firma |

Decision admite `AUTORIZAR` o `RECHAZAR`. Fecha es epoch en milisegundos. La firma
RSA SHA-256 se calcula mediante `Firmas.cadenaResolucion`, que incluye tipo de
operacion, idOrden, username del autorizador, decision y fecha. La privada no se
transmite. El servidor usa la publica configurada para el usuario autenticado.

Solicitar codigo confirma con 202 y `CODIGO_ENVIADO`. Resolver confirma con 200
y `AUTORIZADA` o `RECHAZADA`, segun corresponda. Una orden ya resuelta no admite
otra resolucion; el bloqueo transaccional evita dos resoluciones concurrentes.
La lectura con bloqueo usa `FOR UPDATE OF o` para bloquear la orden sin exigir
permisos de actualizacion sobre la tabla de usuarios de la consulta relacionada.

## Errores y navegacion

- Codigo incorrecto (422): limpia la captura y permite volver a introducirlo.
- Codigo ausente o vencido (410), agotado (423) o utilizado (409): vuelve al
  detalle para solicitar otro. Estos errores no cierran la sesion.
- Firma del solicitante invalida: informa el rechazo, bloquea Autorizar en ese
  detalle y conserva Rechazar. El servidor aplica la comprobacion definitiva.
- Firma del autorizador invalida: vuelve al detalle e indica revisar la llave.
- Orden resuelta por otra solicitud: vuelve a la lista y actualiza pendientes.
- Sesion invalida (401): descarta sesion, llaves y datos y vuelve al login.
- Fallo de conexion o servicio tras enviar: informa que no se pudo confirmar el
  resultado y consulta la lista para revisar el estado. No reenvia la resolucion
  automaticamente. Si tambien falla la consulta, conserva la advertencia.

La red y la firma se ejecutan fuera del hilo JavaFX. Se descartan respuestas de
pantallas abandonadas. Los FXML conservan controles basicos y namespace JavaFX
8.0.0 para Scene Builder 2.0. No se modifica el esquema ni la BD principal.

## Verificacion

`verificar-resolucion` del cliente prueba el contrato con el lector del servidor,
ceros iniciales, datos mal formados, limpieza del codigo y firmas alteradas.
`verificar-sesion` prueba el recorrido de las pantallas, confirmacion, reintentos,
cancelacion, permisos, envios duplicados y fallos de conexion con servicios de
prueba. No controla mouse ni teclado del usuario.

`verificar-autenticacion` del servidor prueba cliente, proxy, servidor, correo
SMTP por TLS local y MySQL aislado. Incluye autorizacion, rechazo con firma del
solicitante invalida, firma del autorizador incorrecta, vinculo de MFA a la
decision, expiracion, intentos, orden propia y persistencia de la firma. Tambien
prueba directamente dos resoluciones concurrentes sobre la misma BD de pruebas.
