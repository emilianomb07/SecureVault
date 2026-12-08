package securevault.cliente.modelo.servicio;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.util.Arrays;
import java.util.List;
import securevault.cliente.configuracion.Configuracion;
import securevault.cliente.modelo.pojo.OrdenRegistro;
import securevault.cliente.modelo.pojo.OrdenResumen;
import securevault.cliente.modelo.pojo.OrdenDetalle;
import securevault.cliente.modelo.pojo.DocumentoResumen;
import securevault.cliente.modelo.pojo.DocumentoDescargado;
import securevault.cliente.modelo.pojo.Decision;
import securevault.cliente.seguridad.SecretoTemporal;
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

    public List<OrdenResumen> consultar(String token) throws Exception {
        try (Mensaje respuesta = enviar("CONSULTAR_ORDENES", DatosOrdenes.codificarConsulta(token))) {
            byte[] datos = respuesta.getDatos();
            try { return DatosOrdenes.leerLista(datos); }
            finally { Arrays.fill(datos, (byte) 0); }
        }
    }

    public OrdenDetalle obtenerDetalle(String token, int id) throws Exception {
        try (Mensaje respuesta = enviar("OBTENER_DETALLE", DatosOrdenes.codificarIdentificador(token, id))) {
            byte[] datos = respuesta.getDatos();
            try { return DatosOrdenes.leerDetalle(datos, id); }
            finally { Arrays.fill(datos, (byte) 0); }
        }
    }

    public DocumentoDescargado obtenerDocumento(String token, DocumentoResumen documento) throws Exception {
        try (Mensaje respuesta = enviar("OBTENER_DOCUMENTO", DatosOrdenes.codificarIdentificador(token, documento.getId()))) {
            byte[] datos = respuesta.getDatos();
            try { return DatosOrdenes.leerDocumento(datos, documento); }
            finally { Arrays.fill(datos, (byte) 0); }
        }
    }

    public void solicitarCodigo(String token, int id, Decision decision) throws Exception {
        try (Mensaje respuesta = enviar("SOLICITAR_CODIGO_RESOLUCION",
                DatosOrdenes.codificarSolicitudResolucion(token, id, decision), 202)) {
            byte[] contenido = respuesta.getDatos();
            try {
                if (!"CODIGO_ENVIADO".equals(new String(contenido, StandardCharsets.UTF_8))) {
                    throw new IOException("No se pudo confirmar el envío del código.");
                }
            } finally { Arrays.fill(contenido, (byte) 0); }
        }
    }

    public String resolver(String token, String usuario, int id, Decision decision,
            SecretoTemporal codigo, PrivateKey privada) throws Exception {
        try (SecretoTemporal secreto = codigo) {
            return secreto.usarConResultado(captura -> {
                long fecha = System.currentTimeMillis();
                byte[] cadena = Firmas.cadenaResolucion(id, usuario, decision.name(), fecha);
                String firma;
                try { firma = Firmas.firmar(cadena, privada); }
                finally { Arrays.fill(cadena, (byte) 0); }
                try (Mensaje respuesta = enviar("RESOLVER_ORDEN",
                        DatosOrdenes.codificarResolucion(token, id, decision, fecha, captura, firma))) {
                    byte[] contenido = respuesta.getDatos();
                    try {
                        String estado = new String(contenido, StandardCharsets.UTF_8);
                        if (!decision.getEstadoResultante().equals(estado)) { throw new IOException("Confirmación de resolución inválida."); }
                        return estado;
                    } finally { Arrays.fill(contenido, (byte) 0); }
                }
            });
        }
    }

    private Mensaje enviar(String operacion, byte[] contenido) throws Exception { return enviar(operacion, contenido, 200); }

    private Mensaje enviar(String operacion, byte[] contenido, int estadoEsperado) throws Exception {
        try (Mensaje solicitud = Mensaje.solicitud(operacion, contenido)) {
            Mensaje respuesta = conexion().enviar(solicitud);
            if (respuesta.getEstado() != estadoEsperado) {
                try (Mensaje error = respuesta) {
                    byte[] datos = error.getDatos();
                    try { throw new ErrorOrdenException(error.getEstado(), new String(datos, StandardCharsets.UTF_8)); }
                    finally { Arrays.fill(datos, (byte) 0); }
                }
            }
            return respuesta;
        } finally { Arrays.fill(contenido, (byte) 0); }
    }
}
