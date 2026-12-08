package securevault.cliente.modelo.servicio;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import securevault.cliente.configuracion.Configuracion;
import securevault.cliente.modelo.pojo.RegistroBitacora;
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
        byte[] contenido = DatosBitacora.codificarConsulta(token);
        try (Mensaje solicitud = Mensaje.solicitud("CONSULTAR_BITACORA", contenido);
             Mensaje respuesta = conexion().enviar(solicitud)) {
            byte[] datos = respuesta.getDatos();
            try {
                if (respuesta.getEstado() != 200) {
                    throw new ErrorBitacoraException(respuesta.getEstado(), new String(datos, StandardCharsets.UTF_8));
                }
                return DatosBitacora.leerLista(datos);
            } finally { Arrays.fill(datos, (byte) 0); }
        } finally { Arrays.fill(contenido, (byte) 0); }
    }
}
