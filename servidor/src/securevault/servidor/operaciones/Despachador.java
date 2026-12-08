package securevault.servidor.operaciones;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Arrays;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.correo.EnviadorCorreo;
import securevault.servidor.datos.ConexionBD;
import securevault.servidor.protocolo.DatosSesion;
import securevault.servidor.protocolo.Mensaje;

public final class Despachador {

    private static final int MAXIMO_BYTES_TOKEN = 4096;

    private final Configuracion configuracion;
    private volatile ServicioSesion sesiones;

    public Despachador(Configuracion configuracion, ServicioSesion sesiones) {
        this.configuracion = configuracion;
        this.sesiones = sesiones;
    }

    private synchronized ServicioSesion sesiones() {
        if (sesiones == null) {
            sesiones = new ServicioSesion(configuracion, ConexionBD.obtenerInstancia(configuracion),
                    new EnviadorCorreo(configuracion));
        }
        return sesiones;
    }

    public Mensaje atender(Mensaje solicitud) {
        if (solicitud.getEstado() != 0) {
            return solicitud.responder(400, new byte[0]);
        }
        if ("COMPROBAR_CONEXION".equals(solicitud.getOperacion())) {
            if (solicitud.getDatos().length != 0) {
                return solicitud.responder(400, new byte[0]);
            }
            return solicitud.responder(200, "DISPONIBLE".getBytes(StandardCharsets.UTF_8));
        }
        if ("INICIAR_SESION".equals(solicitud.getOperacion())
                || "VERIFICAR_MFA".equals(solicitud.getOperacion())) {
            byte[] contenido = solicitud.getDatos();
            boolean mfa = "VERIFICAR_MFA".equals(solicitud.getOperacion());
            try (DatosSesion datos = DatosSesion.leer(contenido, mfa)) {
                ServicioSesion.Resultado resultado = mfa
                        ? sesiones().verificar(datos.getReferencia(), datos.getSecreto())
                        : sesiones().iniciar(datos.getReferencia(), datos.getSecreto());
                byte[] respuesta = resultado.usuario != null
                        ? DatosSesion.codificarAcceso(resultado.contenido, resultado.usuario.getId(),
                                resultado.usuario.getUsername(), resultado.usuario.getRol(), resultado.expiracion)
                        : resultado.contenido.getBytes(StandardCharsets.UTF_8);
                try { return solicitud.responder(resultado.estado, respuesta); }
                finally { Arrays.fill(respuesta, (byte) 0); }
            } catch (IOException ex) {
                return solicitud.responder(400, "DATOS_INVALIDOS".getBytes(StandardCharsets.UTF_8));
            } catch (SQLException | IllegalStateException ex) {
                return solicitud.responder(503, "SERVICIO_NO_DISPONIBLE".getBytes(StandardCharsets.UTF_8));
            } finally {
                Arrays.fill(contenido, (byte) 0);
            }
        }
        if ("CERRAR_SESION".equals(solicitud.getOperacion())) {
            byte[] contenido = solicitud.getDatos();
            try {
                String token = leerTokenPlano(contenido);
                ServicioSesion.Resultado resultado = sesiones().cerrarSesion(token);
                return solicitud.responder(resultado.estado, resultado.contenido.getBytes(StandardCharsets.UTF_8));
            } catch (IOException ex) {
                return solicitud.responder(400, "DATOS_INVALIDOS".getBytes(StandardCharsets.UTF_8));
            } catch (SQLException | IllegalStateException ex) {
                return solicitud.responder(503, "SERVICIO_NO_DISPONIBLE".getBytes(StandardCharsets.UTF_8));
            } finally {
                Arrays.fill(contenido, (byte) 0);
            }
        }
        return solicitud.responder(404, new byte[0]);
    }

    Autorizacion autorizar(String token, String... rolesPermitidos) throws SQLException {
        ServicioSesion.SesionActiva sesion;
        try {
            sesion = sesiones().validarAcceso(token);
        } catch (SecurityException ex) {
            return Autorizacion.rechazada(401, ex.getMessage());
        }
        if (rolesPermitidos != null && rolesPermitidos.length > 0) {
            for (String rol : rolesPermitidos) {
                if (rol.equals(sesion.rol)) {
                    return Autorizacion.permitida(sesion);
                }
            }
            return Autorizacion.rechazada(403, "ROL_NO_AUTORIZADO");
        }
        return Autorizacion.permitida(sesion);
    }

    private static String leerTokenPlano(byte[] contenido) throws IOException {
        if (contenido == null || contenido.length == 0 || contenido.length > MAXIMO_BYTES_TOKEN) {
            throw new IOException("Token ausente o demasiado grande.");
        }
        try {
            String token = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(contenido)).toString();
            if (token.trim().isEmpty()) {
                throw new IOException("Token vacio.");
            }
            return token;
        } catch (CharacterCodingException ex) {
            throw new IOException("Token UTF-8 invalido.", ex);
        }
    }

    static final class Autorizacion {
        final ServicioSesion.SesionActiva sesion;
        final int estadoError;
        final String codigoError;

        private Autorizacion(ServicioSesion.SesionActiva sesion, int estadoError, String codigoError) {
            this.sesion = sesion;
            this.estadoError = estadoError;
            this.codigoError = codigoError;
        }

        static Autorizacion permitida(ServicioSesion.SesionActiva sesion) {
            return new Autorizacion(sesion, 0, null);
        }

        static Autorizacion rechazada(int estado, String codigo) {
            return new Autorizacion(null, estado, codigo);
        }

        boolean esValida() {
            return sesion != null;
        }
    }
}
