# Sesion del cliente

El cliente integra login, MFA, menu por rol, carga local de llaves y cierre con
revocacion. No incorpora todavia las pantallas de ordenes o auditoria.

## Recorrido

1. El login valida campos obligatorios y los limites del protocolo, extrae la
   contrasena a un `SecretoTemporal` y limpia la captura de la pantalla.
2. `modelo.servicio.ServicioSesion` envia `INICIAR_SESION` por el canal cifrado.
3. La respuesta 202 abre MFA y conserva su referencia solo en memoria.
4. El usuario captura seis digitos con el teclado virtual. Confirmar extrae un
   secreto de un solo uso y envia `VERIFICAR_MFA`.
5. Un codigo incorrecto permite recapturar; expiracion, agotamiento, reutilizacion
   o referencia invalida regresan al login. Cancelar tambien descarta la referencia.
   El registro de un intento cancelado queda sujeto a su expiracion en el servidor.
6. El acceso exitoso crea `modelo.pojo.Sesion` con los datos devueltos por el servidor.
   El menu muestra usuario y rol. Operador y autorizador tienen Cargar llaves;
   todos tienen Cerrar sesion. Las opciones de negocio se incorporaran con sus CU.

La red y la carga de archivos se ejecutan fuera del hilo JavaFX. Los botones de
envio se deshabilitan durante la solicitud; cancelar MFA sigue disponible.
Las respuestas de pantallas descartadas no navegan ni cambian la sesion actual.
Si llega un acceso despues de cancelar o cerrar, se descarta localmente y se
intenta revocar en segundo plano. Las tareas en cola descartan secretos pendientes
si la pantalla ya no esta vigente antes de iniciar el envio.

Un temporizador local vuelve al login cuando vence la sesion. Es una ayuda de
interfaz, no una comprobacion de seguridad: el servidor valida firma, expiracion
y revocacion antes de aceptar operaciones protegidas.

## Respuesta de acceso

La respuesta 200 de `VERIFICAR_MFA` incluye datos binarios, en este orden:

| Campo | Codificacion |
|---|---|
| Token | Longitud de 32 bits y UTF-8, hasta 4096 bytes |
| Id de usuario | Entero de 32 bits positivo |
| Username | Longitud y UTF-8, hasta 50 caracteres y 200 bytes |
| Rol | Longitud y UTF-8, hasta 32 bytes |
| Expiracion | Entero de 64 bits, milisegundos desde epoch |

Se utiliza big-endian, como el resto del protocolo. No se permiten datos sobrantes.
`DatosSesion` tiene la misma implementacion en cliente y servidor. El cliente no
decodifica el JWT para obtener identidad o rol ni necesita el secreto de firma.
La informacion llega por la respuesta cifrada del servidor. El rol mostrado en
la interfaz nunca sustituye la autorizacion del servidor.

Este cuerpo sustituye al JWT UTF-8 aislado del incremento anterior: cliente y
servidor deben actualizarse juntos. Las respuestas 202 y de error siguen siendo UTF-8.

## Cierre

`CERRAR_SESION` recibe como cuerpo el token de acceso en UTF-8. El servidor valida
el token y, en una transaccion, inserta su `jti` en `tokens_revocados` y el evento
encadenado de cierre en la bitacora. El fallo de bitacora revierte la revocacion.
Una confirmacion devuelve 200 con `SESION_CERRADA`. Un token invalido, expirado,
de MFA o ya revocado devuelve 401 con `SESION_INVALIDA`.

El cliente descarta primero su sesion y las llaves y regresa al login. Si el
servidor responde 401, el token ya no es util para acceso y la salida termina.
Si falla la conexion o el servicio, informa que la salida fue local y no se pudo
confirmar en el servidor. En ese caso el token conserva la vigencia restante.
Cerrar la ventana tambien descarta datos e intenta revocar sin bloquear JavaFX.
La revocacion al cerrar es de mejor esfuerzo; no se garantiza ante terminacion
forzada del proceso, perdida de red o apagado del equipo.

`ServicioSesion.validarAcceso` del servidor verifica firma, claims y revocacion.
Los siguientes servicios de negocio deben usarla y comprobar sus roles permitidos.

## Llaves locales

Agregar `llave.privada.usuario.ruta` a `cliente.properties.local`. La ruta es
relativa al directorio del archivo de configuracion. Su ausencia no impide login;
se informa al intentar Cargar llaves. La publica del servidor sigue siendo necesaria
para la comunicacion desde antes del login.

`LlavesLocales` carga una privada RSA DER PKCS#8 y la publica del servidor DER X.509,
con los limites de formato y longitud existentes. La privada nunca se transmite.
Al salir se descartan las referencias; los arreglos usados al leer los archivos
se limpian. No se garantiza borrar las copias internas de objetos criptograficos
inmutables. Cargar una llave valida no prueba pertenencia al usuario: el servidor
lo comprobara posteriormente al verificar la firma de la orden o resolucion.

No generar pares nuevos al iniciar sesion. Configurar la llave ya asignada al
usuario en su cliente. Un mismo archivo local no debe distribuir privadas de otros usuarios.

## Ejecucion y pruebas

Preparar cuentas, SMTP y secretos conforme a `autenticacion.md`; despues iniciar
servidor, proxy y cliente desde NetBeans. El cliente puede abrir el login sin
configuracion local completa, pero no podra comunicarse hasta prepararla.

Objetivo Ant del cliente: `verificar-sesion`. Comprueba las pantallas reales con
servicios controlados en test, sin controlar mouse o teclado del usuario. Verifica
asincronia, duplicados, cancelacion y respuestas tardias, errores, llaves validas
e invalidas, roles, expiracion y salida sin conexion. No agrega clases de vista previa.
`verificar-autenticacion` del servidor comprueba ademas el cliente de servicio real
y la revocacion contra MySQL aislado, incluidos cierre repetido y rollback.

Los FXML utilizan namespace JavaFX 8.0.0 y controles basicos compatibles con el
diseno de Scene Builder 2.0; no usan propiedades de accesibilidad posteriores.
