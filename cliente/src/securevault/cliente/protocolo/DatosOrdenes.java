package securevault.cliente.protocolo;

import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.io.IOException;
import java.util.Collections;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import securevault.cliente.modelo.pojo.DocumentoAdjunto;
import securevault.cliente.modelo.pojo.OrdenRegistro;
import securevault.cliente.modelo.pojo.OrdenResumen;
import securevault.cliente.modelo.pojo.OrdenDetalle;
import securevault.cliente.modelo.pojo.DocumentoResumen;
import securevault.cliente.modelo.pojo.DocumentoDescargado;
import securevault.cliente.modelo.pojo.Decision;

public final class DatosOrdenes {

    private DatosOrdenes() { }

    public static byte[] codificarRegistro(String token, OrdenRegistro orden, long fecha, String firma) {
        if (token == null || token.isEmpty() || token.length() > 4096 || orden == null
                || fecha <= 0 || firma == null || firma.isEmpty()) {
            throw new IllegalArgumentException("No se pudo preparar el registro de la orden.");
        }
        List<String> campos = new ArrayList<>();
        campos.add(base64(token));
        campos.add(base64(orden.getMonto()));
        campos.add(base64(orden.getBeneficiario()));
        campos.add(base64(orden.getDescripcion()));
        campos.add(base64(Long.toString(fecha)));
        campos.add(base64(firma));
        campos.add(base64(Integer.toString(orden.getDocumentos().size())));
        for (DocumentoAdjunto documento : orden.getDocumentos()) {
            byte[] contenido = documento.getContenido();
            try {
                String elemento = base64(documento.getNombre()) + "|" + base64(documento.getTipo())
                        + "|" + Base64.getEncoder().encodeToString(contenido);
                campos.add(base64(elemento));
            } finally { Arrays.fill(contenido, (byte) 0); }
        }
        return String.join("|", campos).getBytes(StandardCharsets.UTF_8);
    }

    private static String base64(String texto) {
        return Base64.getEncoder().encodeToString(texto.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] codificarConsulta(String token) {
        if (token == null || token.isEmpty() || token.length() > 4096) {
            throw new IllegalArgumentException("La sesión no es válida.");
        }
        return base64(token).getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] codificarIdentificador(String token, int id) {
        if (id <= 0) { throw new IllegalArgumentException("Identificador inválido."); }
        byte[] consulta = codificarConsulta(token);
        try {
            return (new String(consulta, StandardCharsets.US_ASCII) + "|" + base64(Integer.toString(id)))
                    .getBytes(StandardCharsets.UTF_8);
        } finally { Arrays.fill(consulta, (byte) 0); }
    }

    public static byte[] codificarSolicitudResolucion(String token, int id, Decision decision) {
        if (decision == null) { throw new IllegalArgumentException("Selecciona una decisión."); }
        byte[] identificador = codificarIdentificador(token, id);
        try {
            return (new String(identificador, StandardCharsets.US_ASCII) + "|" + base64(decision.name()))
                    .getBytes(StandardCharsets.UTF_8);
        } finally { Arrays.fill(identificador, (byte) 0); }
    }

    public static byte[] codificarResolucion(String token, int id, Decision decision, long fecha, char[] codigo, String firma) {
        if (fecha <= 0 || codigo == null || codigo.length != 6 || firma == null || firma.isEmpty()) {
            throw new IllegalArgumentException("Datos de resolución inválidos.");
        }
        byte[] solicitud = codificarSolicitudResolucion(token, id, decision);
        byte[] bytes = new byte[6];
        byte[] codificado = null;
        try {
            for (int i = 0; i < bytes.length; i++) {
                if (codigo[i] < '0' || codigo[i] > '9') { throw new IllegalArgumentException("El código debe contener seis dígitos."); }
                bytes[i] = (byte) codigo[i];
            }
            codificado = Base64.getEncoder().encode(bytes);
            byte[] encabezado = (new String(solicitud, StandardCharsets.US_ASCII) + "|" + base64(Long.toString(fecha)) + "|")
                    .getBytes(StandardCharsets.UTF_8);
            byte[] finalFirma = ("|" + base64(firma)).getBytes(StandardCharsets.UTF_8);
            byte[] salida = new byte[encabezado.length + codificado.length + finalFirma.length];
            System.arraycopy(encabezado, 0, salida, 0, encabezado.length);
            System.arraycopy(codificado, 0, salida, encabezado.length, codificado.length);
            System.arraycopy(finalFirma, 0, salida, encabezado.length + codificado.length, finalFirma.length);
            return salida;
        } finally {
            Arrays.fill(solicitud, (byte) 0);
            Arrays.fill(bytes, (byte) 0);
            if (codificado != null) { Arrays.fill(codificado, (byte) 0); }
        }
    }

    public static List<OrdenResumen> leerLista(byte[] contenido) throws IOException {
        try {
            String[] campos = campos(contenido, 10001);
            int cantidad = Integer.parseInt(texto(campos[0], 16));
            if (cantidad < 0 || cantidad != campos.length - 1) { throw new IOException("Lista de órdenes inválida."); }
            List<OrdenResumen> lista = new ArrayList<>(cantidad);
            for (int i = 1; i < campos.length; i++) {
                String[] orden = campos(texto(campos[i], 2048).getBytes(StandardCharsets.UTF_8), 6);
                if (orden.length != 6) { throw new IOException("Resumen incompleto."); }
                lista.add(new OrdenResumen(Integer.parseInt(texto(orden[0], 16)), texto(orden[1], 200),
                        texto(orden[2], 32), texto(orden[3], 600), texto(orden[4], 32),
                        Long.parseLong(texto(orden[5], 32))));
            }
            return Collections.unmodifiableList(lista);
        } catch (IllegalArgumentException ex) { throw new IOException("Lista de órdenes inválida.", ex); }
    }

    public static OrdenDetalle leerDetalle(byte[] contenido, int idEsperado) throws IOException {
        try {
            String[] campos = campos(contenido, 13);
            if (campos.length < 8) { throw new IOException("Detalle incompleto."); }
            int id = Integer.parseInt(texto(campos[0], 16));
            if (id != idEsperado) { throw new IOException("El detalle no corresponde a la orden."); }
            int cantidad = Integer.parseInt(texto(campos[7], 16));
            if (cantidad < 1 || cantidad > 5 || campos.length != 8 + cantidad) { throw new IOException("Documentos inválidos."); }
            OrdenResumen resumen = new OrdenResumen(id, texto(campos[1], 200), texto(campos[2], 32),
                    texto(campos[3], 600), texto(campos[6], 32), Long.parseLong(texto(campos[5], 32)));
            List<DocumentoResumen> documentos = new ArrayList<>();
            for (int i = 8; i < campos.length; i++) {
                String[] doc = campos(texto(campos[i], 2048).getBytes(StandardCharsets.UTF_8), 4);
                if (doc.length != 4) { throw new IOException("Documento incompleto."); }
                documentos.add(new DocumentoResumen(Integer.parseInt(texto(doc[0], 16)), texto(doc[1], 600),
                        texto(doc[2], 16), Integer.parseInt(texto(doc[3], 16))));
            }
            return new OrdenDetalle(resumen, texto(campos[4], 2000), documentos);
        } catch (IllegalArgumentException ex) { throw new IOException("Detalle de orden inválido.", ex); }
    }

    public static DocumentoDescargado leerDocumento(byte[] contenido, DocumentoResumen esperado) throws IOException {
        byte[] datos = null;
        try {
            String[] campos = campos(contenido, 3);
            if (campos.length != 3 || !texto(campos[0], 600).equals(esperado.getNombre())
                    || !texto(campos[1], 16).equals(esperado.getTipo())) {
                throw new IOException("El respaldo no corresponde al seleccionado.");
            }
            if (campos[2].length() > 2796204) { throw new IOException("Documento demasiado grande."); }
            datos = Base64.getDecoder().decode(campos[2]);
            return new DocumentoDescargado(esperado, datos);
        } catch (IllegalArgumentException ex) { throw new IOException("Documento inválido.", ex); }
        finally { if (datos != null) { Arrays.fill(datos, (byte) 0); } }
    }

    private static String[] campos(byte[] datos, int maximo) throws IOException {
        if (datos == null || datos.length == 0 || datos.length > 16777216) { throw new IOException("Respuesta inválida."); }
        String texto = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(datos)).toString();
        String[] partes = texto.split("\\|", maximo + 1);
        if (partes.length > maximo) { throw new IOException("Respuesta con campos adicionales."); }
        return partes;
    }

    private static String texto(String base64, int maximo) throws IOException {
        if (base64.length() > ((maximo + 2) / 3) * 4) { throw new IOException("Campo demasiado grande."); }
        byte[] datos = Base64.getDecoder().decode(base64);
        if (datos.length > maximo) { throw new IOException("Campo demasiado grande."); }
        return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(datos)).toString();
    }
}
