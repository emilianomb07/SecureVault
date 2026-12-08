package securevault.servidor.operaciones;

import java.nio.charset.StandardCharsets;
import securevault.servidor.protocolo.Mensaje;
import securevault.servidor.protocolo.DatosSesion;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.correo.EnviadorCorreo;
import securevault.servidor.datos.ConexionBD;
import java.io.IOException;
import java.sql.SQLException;
import java.util.Arrays;

public final class Despachador {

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
}
