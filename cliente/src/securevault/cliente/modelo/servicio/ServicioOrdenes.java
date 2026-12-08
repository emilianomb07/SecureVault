package securevault.cliente.modelo.servicio;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.Arrays;
import securevault.cliente.configuracion.Configuracion;
import securevault.cliente.modelo.pojo.OrdenRegistro;
import securevault.cliente.protocolo.DatosOrdenes;
import securevault.cliente.protocolo.Firmas;
import securevault.cliente.protocolo.Mensaje;
import securevault.cliente.red.ConexionProxy;

public class ServicioOrdenes {

    private Configuracion configuracion;
    private ConexionProxy conexion;

    public ServicioOrdenes() { }

    public ServicioOrdenes(Configuracion configuracion) { this.configuracion = configuracion; }

    private synchronized ConexionProxy conexion() throws Exception {
        if (configuracion == null) { configuracion = Configuracion.cargar(); }
        if (conexion == null) { conexion = new ConexionProxy(configuracion); }
        return conexion;
    }

    public int registrar(String token, String usuario, OrdenRegistro orden, PrivateKey privada) throws Exception {
        long fecha = System.currentTimeMillis();
        byte[] cadena = Firmas.cadenaOrden(usuario, orden.getMonto(), orden.getBeneficiario(), orden.getDescripcion(), fecha);
        String firma;
        try { firma = Firmas.firmar(cadena, privada); }
        finally { Arrays.fill(cadena, (byte) 0); }
        byte[] contenido = DatosOrdenes.codificarRegistro(token, orden, fecha, firma);
        try (Mensaje solicitud = Mensaje.solicitud("REGISTRAR_ORDEN", contenido);
             Mensaje respuesta = conexion().enviar(solicitud)) {
            byte[] datos = respuesta.getDatos();
            try {
                String texto = new String(datos, StandardCharsets.UTF_8);
                if (respuesta.getEstado() != 200) { throw new ErrorOrdenException(respuesta.getEstado(), texto); }
                int id;
                try { id = Integer.parseInt(texto); }
                catch (NumberFormatException ex) { throw new IOException("No se pudo interpretar la confirmación de registro.", ex); }
                if (id <= 0) { throw new IOException("La confirmación no contiene un identificador válido."); }
                return id;
            } finally { Arrays.fill(datos, (byte) 0); }
        } finally { Arrays.fill(contenido, (byte) 0); }
    }
}
