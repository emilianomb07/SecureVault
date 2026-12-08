package securevault.servidor.operaciones;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Base64;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.correo.EnviadorCorreo;
import securevault.servidor.datos.ConexionBD;
import securevault.servidor.protocolo.DatosSesion;
import securevault.servidor.protocolo.Mensaje;
import securevault.servidor.protocolo.DatosResolucion;
import securevault.servidor.protocolo.DatosBitacora;
import securevault.servidor.seguridad.Bitacora;

public final class Despachador {

    private static final int MAXIMO_BYTES_TOKEN = 4096;

    private final Configuracion configuracion;
    private volatile ServicioSesion sesiones;
    private volatile ServicioOrdenes ordenes;
    private final Bitacora bitacora = new Bitacora();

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

    private synchronized ServicioOrdenes ordenes() {
        if (ordenes == null) {
            ordenes = new ServicioOrdenes(configuracion, ConexionBD.obtenerInstancia(configuracion),
                    new EnviadorCorreo(configuracion));
        }
        return ordenes;
    }

    public Mensaje atender(Mensaje solicitud) {
        if (solicitud.getEstado() != 0) {
            return solicitud.responder(400, new byte[0]);
        }
        String op = solicitud.getOperacion();
        if ("COMPROBAR_CONEXION".equals(op)) {
            if (solicitud.getDatos().length != 0) {
                return solicitud.responder(400, new byte[0]);
            }
            return solicitud.responder(200, "DISPONIBLE".getBytes(StandardCharsets.UTF_8));
        }
        if ("INICIAR_SESION".equals(op) || "VERIFICAR_MFA".equals(op)) {
            byte[] contenido = solicitud.getDatos();
            boolean mfa = "VERIFICAR_MFA".equals(op);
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
                return datosInvalidos(solicitud, null);
            } catch (SQLException | IllegalStateException ex) {
                return solicitud.responder(503, "SERVICIO_NO_DISPONIBLE".getBytes(StandardCharsets.UTF_8));
            } finally {
                Arrays.fill(contenido, (byte) 0);
            }
        }
        if ("CERRAR_SESION".equals(op)) {
            byte[] contenido = solicitud.getDatos();
            try {
                String token = leerTokenPlano(contenido);
                ServicioSesion.Resultado resultado = sesiones().cerrarSesion(token);
                if (resultado.estado == 400 && "DATOS_INVALIDOS".equals(resultado.contenido)) {
                    return datosInvalidos(solicitud, null);
                }
                return solicitud.responder(resultado.estado, resultado.contenido.getBytes(StandardCharsets.UTF_8));
            } catch (IOException ex) {
                return datosInvalidos(solicitud, null);
            } catch (SQLException | IllegalStateException ex) {
                return solicitud.responder(503, "SERVICIO_NO_DISPONIBLE".getBytes(StandardCharsets.UTF_8));
            } finally {
                Arrays.fill(contenido, (byte) 0);
            }
        }
        if ("RESOLVER_ORDEN".equals(op)) { return atenderResolucion(solicitud); }
        if ("CONSULTAR_BITACORA".equals(op) || "VALIDAR_BITACORA".equals(op)) { return atenderBitacora(solicitud); }
        if ("REGISTRAR_ORDEN".equals(op)
                || "CONSULTAR_ORDENES".equals(op)
                || "OBTENER_DETALLE".equals(op)
                || "OBTENER_DOCUMENTO".equals(op)
                || "SOLICITAR_CODIGO_RESOLUCION".equals(op)) {
            return atenderOrden(solicitud, op);
        }
        return solicitud.responder(404, new byte[0]);
    }

    private Mensaje atenderBitacora(Mensaje solicitud) {
        byte[] contenido = solicitud.getDatos();
        ServicioSesion.SesionActiva sesion = null;
        try {
            Autorizacion auth = autorizar(DatosBitacora.leerToken(contenido), solicitud.getOperacion(), "AUDITOR");
            if (!auth.esValida()) {
                return solicitud.responder(auth.estadoError, auth.codigoError.getBytes(StandardCharsets.UTF_8));
            }
            sesion = auth.sesion;
            try {
                ServicioBitacora servicio = new ServicioBitacora(ConexionBD.obtenerInstancia(configuracion));
                byte[] datos = "VALIDAR_BITACORA".equals(solicitud.getOperacion())
                        ? servicio.validar(auth.sesion, configuracion.getRespuestaMaximoBytes())
                        : servicio.consultar(auth.sesion, configuracion.getRespuestaMaximoBytes());
                try { return solicitud.responder(200, datos); }
                finally { Arrays.fill(datos, (byte) 0); }
            } catch (IOException ex) {
                return solicitud.responder(413, "BITACORA_DEMASIADO_GRANDE".getBytes(StandardCharsets.UTF_8));
            }
        } catch (IOException ex) {
            return datosInvalidos(solicitud, sesion);
        } catch (SQLException | IllegalStateException ex) {
            return solicitud.responder(503, "SERVICIO_NO_DISPONIBLE".getBytes(StandardCharsets.UTF_8));
        } finally { Arrays.fill(contenido, (byte) 0); }
    }

    private Mensaje atenderOrden(Mensaje solicitud, String op) {
        byte[] contenido = solicitud.getDatos();
        ServicioSesion.SesionActiva sesion = null;
        try {
            String texto = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(contenido)).toString();
            String[] campos = texto.split("\\|", -1);
            if (campos.length == 0 || campos[0].isEmpty()) {
                return datosInvalidos(solicitud, null);
            }
            String token = new String(Base64.getDecoder().decode(campos[0]), StandardCharsets.UTF_8);
            String[] roles = rolesParaOrden(op);
            Autorizacion auth = autorizar(token, op, roles);
            if (!auth.esValida()) {
                return solicitud.responder(auth.estadoError,
                        auth.codigoError.getBytes(StandardCharsets.UTF_8));
            }
            sesion = auth.sesion;
            ServicioOrdenes.Resultado res = ejecutarOrden(op, auth.sesion, campos);
            if (res.estado == 400 && "DATOS_INVALIDOS".equals(res.texto())) { return datosInvalidos(solicitud, sesion); }
            return solicitud.responder(res.estado, res.datos);
        } catch (CharacterCodingException | IllegalArgumentException ex) {
            return datosInvalidos(solicitud, sesion);
        } catch (SQLException | IllegalStateException ex) {
            return solicitud.responder(503, "SERVICIO_NO_DISPONIBLE".getBytes(StandardCharsets.UTF_8));
        } finally {
            Arrays.fill(contenido, (byte) 0);
        }
    }

    private ServicioOrdenes.Resultado ejecutarOrden(
            String op,
            ServicioSesion.SesionActiva sesion,
            String[] campos) throws SQLException {
        if ("REGISTRAR_ORDEN".equals(op)) {
            return ordenes().registrarOrden(sesion, campos);
        }
        if ("CONSULTAR_ORDENES".equals(op)) {
            if (campos.length != 1) { return ServicioOrdenes.Resultado.texto(400, "DATOS_INVALIDOS"); }
            return ordenes().consultarOrdenes(sesion);
        }
        if ("OBTENER_DETALLE".equals(op)) {
            return ordenes().obtenerDetalle(sesion, campos);
        }
        if ("OBTENER_DOCUMENTO".equals(op)) {
            return ordenes().obtenerDocumento(sesion, campos);
        }
        if ("SOLICITAR_CODIGO_RESOLUCION".equals(op)) {
            return ordenes().solicitarCodigoResolucion(sesion, campos);
        }
        throw new IllegalArgumentException("Operacion no admitida.");
    }

    private Mensaje atenderResolucion(Mensaje solicitud) {
        byte[] contenido = solicitud.getDatos();
        ServicioSesion.SesionActiva sesion = null;
        try (DatosResolucion datos = DatosResolucion.leer(contenido)) {
            Autorizacion auth = autorizar(datos.getToken(), solicitud.getOperacion(), "AUTORIZADOR");
            if (!auth.esValida()) {
                return solicitud.responder(auth.estadoError, auth.codigoError.getBytes(StandardCharsets.UTF_8));
            }
            sesion = auth.sesion;
            ServicioOrdenes.Resultado resultado = ordenes().resolverOrden(auth.sesion, datos);
            return solicitud.responder(resultado.estado, resultado.datos);
        } catch (IOException | IllegalArgumentException ex) {
            return datosInvalidos(solicitud, sesion);
        } catch (SQLException | IllegalStateException ex) {
            return solicitud.responder(503, "SERVICIO_NO_DISPONIBLE".getBytes(StandardCharsets.UTF_8));
        } finally { Arrays.fill(contenido, (byte) 0); }
    }

    private static String[] rolesParaOrden(String op) {
        if ("REGISTRAR_ORDEN".equals(op)) {
            return new String[] {"OPERADOR"};
        }
        if ("CONSULTAR_ORDENES".equals(op) || "OBTENER_DETALLE".equals(op) || "OBTENER_DOCUMENTO".equals(op)) {
            return new String[] {"OPERADOR", "AUTORIZADOR"};
        }
        return new String[] {"AUTORIZADOR"};
    }

    private Autorizacion autorizar(String token, String operacion, String... rolesPermitidos) throws SQLException {
        ServicioSesion.SesionActiva sesion;
        try {
            sesion = sesiones().validarAcceso(token);
        } catch (SecurityException ex) {
            String codigo = "TOKEN_EXPIRADO".equals(ex.getMessage()) ? "TOKEN_EXPIRADO"
                    : "TOKEN_REVOCADO".equals(ex.getMessage()) ? "TOKEN_REVOCADO" : "TOKEN_INVALIDO";
            registrarRechazo(null, operacion, "ACCESO_RECHAZADO", codigo);
            return Autorizacion.rechazada(401, codigo);
        }
        if (rolesPermitidos != null && rolesPermitidos.length > 0) {
            for (String rol : rolesPermitidos) {
                if (rol.equals(sesion.rol)) {
                    return Autorizacion.permitida(sesion);
                }
            }
            registrarRechazo(sesion, operacion, "ACCESO_RECHAZADO", "ROL_NO_AUTORIZADO");
            return Autorizacion.rechazada(403, "ROL_NO_AUTORIZADO");
        }
        return Autorizacion.permitida(sesion);
    }

    private Mensaje datosInvalidos(Mensaje solicitud, ServicioSesion.SesionActiva sesion) {
        try {
            registrarRechazo(sesion, solicitud.getOperacion(), "SOLICITUD_RECHAZADA", "DATOS_INVALIDOS");
            return solicitud.responder(400, "DATOS_INVALIDOS".getBytes(StandardCharsets.UTF_8));
        } catch (SQLException | IllegalStateException ex) {
            return solicitud.responder(503, "SERVICIO_NO_DISPONIBLE".getBytes(StandardCharsets.UTF_8));
        }
    }

    private void registrarRechazo(ServicioSesion.SesionActiva sesion, String operacion, String accion, String codigo) throws SQLException {
        bitacora.transaccion(ConexionBD.obtenerInstancia(configuracion), conexion -> {
            bitacora.registrar(conexion, sesion == null ? null : sesion.idUsuario,
                    sesion == null ? "DESCONOCIDO" : sesion.username, accion,
                    "OPERACION:" + operacion, "RECHAZADO", codigo);
            return null;
        });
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
