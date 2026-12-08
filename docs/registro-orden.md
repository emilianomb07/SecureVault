# Registro de ordenes en el cliente

Implementa la captura y el envio de CU04. Consulta y resolucion se describen en
`consulta-ordenes.md` y `resolucion-orden.md`. Se conserva el protocolo con `|` y Base64.

## Uso

El operador carga su llave privada desde el menu. Nueva orden permanece
deshabilitada hasta completar esa carga y no aparece para autorizador o auditor.
La comprobacion de rol y token del servidor sigue siendo obligatoria.

El formulario captura monto, beneficiario, descripcion y de uno a cinco respaldos.
Admite PDF, JPG/JPEG y PNG, hasta 2 MiB por archivo. Comprueba extension, cabecera,
nombre y tamano; esto no equivale a analizar por completo el formato ni a un antivirus.
La lectura esta acotada a 2 MiB mas un byte, incluso si el archivo crece durante la lectura.
Si un lote contiene un documento invalido, no se incorpora parcialmente.

El monto admite entrada con hasta dos decimales y se normaliza sin redondear:
`12.5` se envia y firma como `12.50`. Beneficiario admite hasta 150 caracteres y
descripcion hasta 500, con las mismas reglas de caracteres de control del servidor.

Registrar orden abre una confirmacion con los datos y los nombres y tamanos de
los respaldos. Seguir editando conserva la captura. Firmar y enviar usa una
captura inmutable de los datos revisados y deshabilita acciones duplicadas.
Lectura, firma y red se ejecutan fuera del hilo JavaFX.

Al recibir el identificador confirmado por el servidor, se limpia el formulario
y se regresa al menu. Los rechazos recuperables conservan la captura. Un 401
descarta la sesion y las llaves y regresa al login. No hay reintentos automaticos:
si se pierde la respuesta, el registro podria haberse confirmado en el servidor.

## Firma y contrato

`protocolo.Firmas` coincide con el servidor salvo por el paquete. Se firma con
SHA256withRSA la cadena canonica de tipo ORDEN, usuario, monto, beneficiario,
descripcion y fecha. Cada componente se codifica en Base64 y se separa con `|`.
La fecha se genera al enviar, en milisegundos desde epoch. La privada no se transmite.
Los documentos son respaldos de negocio; no forman parte de esa firma. El canal
cifrado y autenticado protege el paquete completo durante la comunicacion.

`DatosOrdenes` construye el cuerpo de `REGISTRAR_ORDEN` con estos campos:

```text
Base64(token)|Base64(monto)|Base64(beneficiario)|Base64(descripcion)|Base64(fecha)|Base64(firma)|Base64(cantidad)|Base64(documento1)|...
```

Cada documento es a su vez `Base64(nombre)|Base64(tipo)|Base64(contenido)`.
El servidor devuelve estado 200 y el identificador decimal de la orden en UTF-8.
La firma, el token, los documentos y los datos se vuelven a comprobar en el servidor.

El maximo individual no garantiza que cualquier combinacion de archivos quepa:
el paquete completo sigue limitado por cliente/proxy/servidor. Las capas de
Base64 aumentan el tamano. El cliente rechaza con 413 lo que supera su limite
antes de abrir el socket; el proxy puede aplicar uno menor. La interfaz conserva
la orden e indica reducir los adjuntos. Este incremento no aumenta esos limites.

## Comprobaciones

`verificar-registro` del cliente comprueba validaciones, lectura, formato y firma
contra las clases del servidor. `verificar-sesion` incluye el formulario real con
servicios controlados, confirmacion, edicion, rechazo, duplicados, permisos y 401.
`verificar-autenticacion` del servidor incorpora registro con el servicio real del
cliente por proxy y servidor, MySQL aislado, campos cifrados, respaldo almacenado,
firma incorrecta, tamano excesivo y token revocado.

La preparacion de pruebas necesita ademas SELECT/INSERT/UPDATE sobre ordenes y
SELECT/INSERT sobre documentos para el usuario restringido de pruebas. No se
modifican tablas ni permisos de la base principal.
