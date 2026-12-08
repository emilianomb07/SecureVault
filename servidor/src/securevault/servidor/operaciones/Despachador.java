package securevault.servidor.operaciones;

import java.nio.charset.StandardCharsets;
import securevault.servidor.protocolo.Mensaje;

public final class Despachador {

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
        return solicitud.responder(404, new byte[0]);
    }
}
