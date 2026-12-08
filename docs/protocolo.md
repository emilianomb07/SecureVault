# Protocolo de comunicacion

Version 1. Los tres proyectos conservan su independencia. Las implementaciones de
`Trama` coinciden salvo por el paquete. `Mensaje`, `CifradoHibrido` y `Llaves`
coinciden en cliente y servidor; `SobreHmac` coincide en proxy y servidor.
Al modificar estos formatos se deben actualizar ambos extremos y ejecutar la prueba de integracion.

## Transporte

Una conexion TCP transporta una solicitud y una respuesta. Despues se cierra.
Cada trama es un entero de 32 bits con signo, en orden big-endian, seguido por
esa cantidad de bytes. Se rechazan longitudes negativas o superiores al limite
antes de reservar el arreglo. Las longitudes internas tambien se contrastan con
los bytes disponibles del paquete antes de reservar memoria.

Valores por defecto:

| Tramo | Direccion | Limite |
|---|---|---|
| Cliente al proxy | 127.0.0.1:5000 | 16 MiB, incluido el paquete cifrado |
| Proxy al servidor | 127.0.0.1:6000 | 22 MiB, incluido el sobre HMAC |
| Respuesta al cliente | A traves del proxy | 16 MiB, incluido el paquete cifrado |

El aumento a 22 MiB permite envolver en Base64 una solicitud de 16 MiB.
El cliente espera hasta 5 segundos para conectar y 35 para recibir respuesta.
El proxy espera hasta 10 segundos al cliente y 30 al servidor. El servidor espera
hasta 10 segundos para leer de cada conexion. Estos tiempos son de inactividad de
lectura, no un plazo total para toda la transferencia.
El servidor atiende hasta 16 conexiones simultaneas y mantiene 16 en espera;
ambos limites son configurables. El proxy tambien usa 16 trabajadores y una cola de 16.
Si se satura la cola, se cierra la conexion nueva.

## Mensaje interno

El mensaje se cifra completo. Viaja en UTF-8 con campos separados por `|`:

```text
1|UUID|OPERACION|estado|Base64(datos)
```

| Campo | Codificacion |
|---|---|
| Version | Texto `1` |
| Identificador | UUID estandar |
| Operacion | Texto UTF-8 estricto sin `|`, entre 1 y 128 bytes |
| Estado | Entero decimal; `0` en solicitudes, `100` a `599` en respuestas |
| Datos | Contenido binario en Base64 estandar (vacio si no hay datos) |

No se permiten separadores adicionales ni campos sobrantes. La respuesta conserva
el UUID y la operacion; el cliente comprueba ambos antes de aceptarla. No se
serializan objetos Java. Los UUID asocian respuestas con solicitudes; no son
autenticacion ni un mecanismo de rechazo de solicitudes repetidas.

La operacion tecnica es `COMPROBAR_CONEXION`, sin datos. Responde con estado
200 y datos UTF-8 `DISPONIBLE`. Datos inesperados producen 400 y una operacion
desconocida produce 404, ambos sin datos. Es una operacion tecnica de comprobacion,
no un caso de uso ni una sesion de usuario.

Las operaciones `INICIAR_SESION` y `VERIFICAR_MFA` y sus cuerpos se describen en
`autenticacion.md`. `sesion-cliente.md` detalla la respuesta de acceso y
`CERRAR_SESION`. Las contrasenas y codigos se codifican directamente desde
arreglos de caracteres. El propietario de cada `Mensaje` debe cerrarlo al terminar
para sobrescribir sus datos. Las respuestas se mantienen cifradas en transporte.

`bitacora.md` describe `CONSULTAR_BITACORA` y `VALIDAR_BITACORA`, exclusivas del
auditor, y sus respuestas por registro. Utilizan el mismo canal y mensaje interno.
El servidor registra la consulta de bitacora, los rechazos de autenticacion o
rol y las solicitudes de negocio con datos invalidos. Si falla ese registro, devuelve 503 sin confirmar
una operacion exitosa ni entregar sus datos.

## Cifrado

Se genera una llave AES aleatoria de 128 bits por intercambio. La solicitud la
protege con RSA-OAEP, SHA-256 y MGF1-SHA-256, etiqueta vacia. Las llaves RSA
admitidas tienen entre 2048 y 4096 bits.

El contenido se protege con AES-GCM, IV aleatorio de 12 bytes y etiqueta de 128 bits.
La respuesta utiliza la misma llave AES y un IV nuevo. El prefijo de direccion
(`SOLICITUD` o `CIFRADA`) se incluye como datos autenticados (AAD) en GCM, de modo
que una solicitud no pueda interpretarse como respuesta.

| Solicitud cifrada | Respuesta cifrada |
|---|---|
| `SOLICITUD\|Base64(llaveRSA)\|Base64(IV)\|Base64(cifradoGCM)` | `CIFRADA\|Base64(IV)\|Base64(cifradoGCM)` |

Las llaves AES y los buffers claros temporales del intercambio se sobrescriben
al terminar. Esto no supone que todas las copias internas de la JVM y sus
proveedores criptograficos puedan borrarse manualmente.

## Sobre del proxy

El proxy no descifra. Envia una trama cuyo contenido UTF-8 es:

```text
AccessKeyId|Base64(paqueteCifrado)|Base64(HMAC)
```

El HMAC-SHA256 se calcula sobre los bytes UTF-8 de
`AccessKeyId|Base64(paqueteCifrado)` con la PSK decodificada. Proxy y servidor
usan el mismo identificador y la misma PSK, de al menos 32 bytes, configurada
en Base64 mediante `SV_ACCESS_KEY_ID` y `SV_PSK`. Las variables de entorno tienen
prioridad sobre `.env`. El identificador no admite `|` y su maximo es 128 caracteres.
El servidor verifica el identificador y el HMAC antes de descifrar. Un sobre o un
paquete invalido cierra la conexion sin revelar el motivo al solicitante.

## Errores

Los errores propios del proxy son tramas en claro:

| Contenido | Significado |
|---|---|
| `PROXY\|429 DEMASIADAS PETICIONES` | Se excedio el limite por IP |
| `PROXY\|413 TRAMA DEMASIADO GRANDE` | La solicitud supera el limite |
| `PROXY\|500 ERROR INTERNO` | El servidor no respondio o no acepto el paquete |

El cliente los reconoce antes de descifrar y lanza `ErrorProxyException` con el
codigo. Estos errores no estan autenticados; solo informan un fallo de transporte
y nunca conceden acceso ni establecen una sesion. Un timeout o una desconexion
tambien se informa mediante una excepcion de entrada/salida.

## Configuracion local

1. Copiar los `.properties.example` como `.properties.local` en cada proyecto.
2. Ejecutar `securevault.servidor.herramientas.ConfiguracionInicial` con un unico
   argumento: la ruta de un directorio nuevo. Genera `servidor.key` (DER PKCS#8),
   `servidor-publica.key` (DER X.509) y `.env` con identificador, PSK y secreto JWT aleatorios.
   No sustituye directorios existentes y no imprime secretos.
3. Guardar la privada solo en el servidor. Configurar `llave.privada.servidor.ruta`.
   Distribuir la publica al cliente por un medio confiable y configurar
   `llave.publica.servidor.ruta`. Las rutas relativas se resuelven desde el archivo
   de configuracion, no desde el directorio del proceso.
4. Copiar las entradas de comunicacion de `.env` al proxy y al servidor, conservando
   los demas secretos locales que ya existan. No sobrescribir otros archivos `.env`.
5. Configurar `SV_DB_PASSWORD`, la conexion MySQL y SMTP del servidor. La aplicacion
   conserva su comprobacion JDBC al arrancar y valida la configuracion de autenticacion.
6. Iniciar servidor y luego proxy. El cliente de red queda disponible mediante
   `ConexionProxy.enviar`, invocado por el servicio de sesion de las pantallas.

Los archivos `.key`, `.env` y `.properties.local` estan excluidos de Git.
Nunca distribuir la privada del servidor ni la PSK al cliente.

## Verificacion

Ejecutar el objetivo Ant `verificar-comunicacion` de `cliente/build.xml` con JDK 8.
Compila los tres proyectos y usa el servidor TCP, el manejador del proxy y el
cliente de red reales, con puertos locales de prueba y llaves generadas durante
la ejecucion. No abre pantallas, no usa correo y no modifica MySQL. El entorno
temporal de pruebas se elimina al terminar.

La autenticacion y la emision de tokens se describen en `autenticacion.md`.
El transporte no implementa por si mismo permisos ni proteccion contra repeticion
de operaciones de negocio. No habilitar operaciones protegidas antes de incorporar
sus controles de autenticacion, revocacion y autorizacion.
