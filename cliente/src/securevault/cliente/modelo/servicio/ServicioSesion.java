package securevault.cliente.modelo.servicio;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import securevault.cliente.configuracion.Configuracion;
import securevault.cliente.modelo.pojo.Sesion;
import securevault.cliente.protocolo.DatosSesion;
import securevault.cliente.protocolo.Mensaje;
import securevault.cliente.red.ConexionProxy;
import securevault.cliente.seguridad.LlavesLocales;
import securevault.cliente.seguridad.SecretoTemporal;

public class ServicioSesion {

    private Configuracion configuracion;
    private ConexionProxy conexion;

    public ServicioSesion() {
    }

    public ServicioSesion(Configuracion configuracion) {
        this.configuracion = configuracion;
    }

    private synchronized Configuracion configuracion() throws IOException {
        if (configuracion == null) { configuracion = Configuracion.cargar(); }
        return configuracion;
    }

    private synchronized ConexionProxy conexion() throws Exception {
        if (conexion == null) { conexion = new ConexionProxy(configuracion()); }
        return conexion;
    }

    public String iniciar(String usuario, SecretoTemporal contrasena) throws Exception {
        try (SecretoTemporal secreto = contrasena) {
            return secreto.usarConResultado(captura -> {
                try (Mensaje respuesta = enviar("INICIAR_SESION", DatosSesion.codificarInicio(usuario, captura))) {
                    exigir(respuesta, 202);
                    byte[] contenido = respuesta.getDatos();
                    try {
                        String desafio = new String(contenido, StandardCharsets.UTF_8);
                        if (desafio.isEmpty() || contenido.length > 4096) {
                            throw new IOException("Respuesta de acceso invalida.");
                        }
                        return desafio;
                    } finally { Arrays.fill(contenido, (byte) 0); }
                }
            });
        }
    }

    public Sesion verificar(String desafio, SecretoTemporal codigo) throws Exception {
        try (SecretoTemporal secreto = codigo) {
            return secreto.usarConResultado(captura -> {
                try (Mensaje respuesta = enviar("VERIFICAR_MFA", DatosSesion.codificarMfa(desafio, captura))) {
                    exigir(respuesta, 200);
                    byte[] contenido = respuesta.getDatos();
                    try { return new Sesion(DatosSesion.leerAcceso(contenido)); }
                    finally { Arrays.fill(contenido, (byte) 0); }
                }
            });
        }
    }

    public void cerrar(String token) throws Exception {
        try (Mensaje respuesta = enviar("CERRAR_SESION", token.getBytes(StandardCharsets.UTF_8))) {
            if (respuesta.getEstado() != 401) { exigir(respuesta, 200); }
        }
    }

    public LlavesLocales cargarLlaves() throws Exception {
        return LlavesLocales.cargar(configuracion());
    }

    private Mensaje enviar(String operacion, byte[] contenido) throws Exception {
        try (Mensaje solicitud = Mensaje.solicitud(operacion, contenido)) {
            return conexion().enviar(solicitud);
        } finally { Arrays.fill(contenido, (byte) 0); }
    }

    private static void exigir(Mensaje respuesta, int estado) throws IOException {
        if (respuesta.getEstado() != estado) {
            byte[] contenido = respuesta.getDatos();
            try {
                throw new ErrorSesionException(respuesta.getEstado(), new String(contenido, StandardCharsets.UTF_8));
            } finally { Arrays.fill(contenido, (byte) 0); }
        }
    }
}
