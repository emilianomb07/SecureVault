# SecureVault Proxy

Barrera perimetral entre los clientes y el servidor. Recibe la trama del cliente, aplica el rate limit y el tamano maximo, la envuelve en un sobre HMAC y la reenvia al servidor. Devuelve la respuesta del servidor sin modificarla. No descifra nada.

## Configuracion

1. Copiar `proxy.properties.example` como `proxy.properties.local` (en esta misma carpeta).
2. Definir las variables `SV_ACCESS_KEY_ID` y `SV_PSK`, con **los mismos valores que el servidor**. Hay dos formas:
   - Variables de entorno de Windows (`setx SV_PSK "valor"` y reiniciar NetBeans).
   - Un archivo `.env` en esta carpeta:
     ```
     SV_ACCESS_KEY_ID=valor
     SV_PSK=valor_en_base64
     ```
3. `SV_PSK` va en **Base64** y debe decodificar a 32 bytes o mas. El proxy y el servidor la decodifican igual.

`proxy.properties.local` y `.env` estan en el `.gitignore`: no se suben al repositorio.

## Ejecucion

En NetBeans: Run Project. La consola muestra `[PROXY] Escuchando en el puerto 5000, reenviando a 127.0.0.1:6000`.

## Respuestas propias del proxy

Se envian en claro (el proxy no conoce la llave AES), con el mismo formato de trama:

| Respuesta | Cuando |
|---|---|
| `PROXY\|429 DEMASIADAS PETICIONES` | La IP supero el limite de peticiones por segundo |
| `PROXY\|413 TRAMA DEMASIADO GRANDE` | La trama declara mas bytes que `trama.maximo.bytes` |
| `PROXY\|500 ERROR INTERNO` | No se pudo conectar con el servidor, o el servidor cerro sin responder |

## Pruebas (carpeta `test`)

Con Run File sobre cada clase:

| Clase | Que prueba |
|---|---|
| `LimitadorPeticionesTest` | El rate limit por IP y por segundo |
| `ServidorFalso` | Hace de servidor en el 6000: verifica el sobre HMAC y responde `CIFRADA\|eco`. Con el argumento `psk-incorrecta` usa otra PSK, para probar el rechazo |
| `ClienteFalso` | Con el proxy y `ServidorFalso` corriendo: trama normal, trama de 20 MB (413) y rafaga de 10 (429) |

## Compatibilidad con los otros modulos

- `Trama`, `TramaDemasiadoGrandeException` y `SobreHmac` deben ser **identicas** en el servidor (solo cambia el `package`).
- El servidor escucha en `127.0.0.1:6000` y acepta sobres de hasta 22 MB (un paquete de 16 MB crece a ~21.3 MB al pasar a Base64 en el sobre).
- Si el sobre no es valido, el servidor cierra la conexion sin responder y el proxy contesta `PROXY|500`.
- El cliente debe revisar si la respuesta empieza con `PROXY|` antes de intentar descifrarla, y esperar mas de 30 s (el proxy espera hasta 30 s al servidor).
