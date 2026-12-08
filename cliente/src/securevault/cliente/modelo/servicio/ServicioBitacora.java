package securevault.cliente.modelo.servicio;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import securevault.cliente.configuracion.Configuracion;
import securevault.cliente.modelo.pojo.RegistroBitacora;
import securevault.cliente.modelo.pojo.ResultadoAuditoria;
import securevault.cliente.protocolo.DatosBitacora;
import securevault.cliente.protocolo.Mensaje;
import securevault.cliente.red.ConexionProxy;

public class ServicioBitacora {

    private Configuracion configuracion;
    private ConexionProxy conexion;

    public ServicioBitacora() { }

    public ServicioBitacora(Configuracion configuracion) { this.configuracion = configuracion; }

    private synchronized ConexionProxy conexion() throws Exception {
        if (configuracion == null) { configuracion = Configuracion.cargar(); }
        if (conexion == null) { conexion = new ConexionProxy(configuracion); }
        return conexion;
    }

    public List<RegistroBitacora> consultar(String token) throws Exception {
        try (Mensaje respuesta = enviar(token, "CONSULTAR_BITACORA")) {
            byte[] datos = respuesta.getDatos();
            try { return DatosBitacora.leerLista(datos); }
            finally { Arrays.fill(datos, (byte) 0); }
        }
    }

    public List<ResultadoAuditoria> validar(String token) throws Exception {
        try (Mensaje respuesta = enviar(token, "VALIDAR_BITACORA")) {
            byte[] datos = respuesta.getDatos();
            try { return DatosBitacora.leerAuditoria(datos); }
            finally { Arrays.fill(datos, (byte) 0); }
        }
    }

    private Mensaje enviar(String token, String operacion) throws Exception {
        byte[] contenido = DatosBitacora.codificarConsulta(token);
        try (Mensaje solicitud = Mensaje.solicitud(operacion, contenido)) {
            Mensaje respuesta = conexion().enviar(solicitud);
            if (respuesta.getEstado() != 200) {
                try (Mensaje error = respuesta) {
                    byte[] datos = error.getDatos();
                    try { throw new ErrorBitacoraException(error.getEstado(), new String(datos, StandardCharsets.UTF_8)); }
                    finally { Arrays.fill(datos, (byte) 0); }
                }
            }
            return respuesta;
        } finally { Arrays.fill(contenido, (byte) 0); }
    }
}
