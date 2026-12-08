package securevault.servidor.protocolo;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import securevault.servidor.dominio.RegistroBitacora;

public final class DatosBitacora {

    private DatosBitacora() { }

    public static String leerToken(byte[] contenido) throws IOException {
        if (contenido == null || contenido.length == 0 || contenido.length > 5464) {
            throw new IOException("Solicitud de bitacora invalida.");
        }
        byte[] token = null;
        try {
            token = Base64.getDecoder().decode(contenido);
            if (token.length == 0 || token.length > 4096) { throw new IOException("Token invalido."); }
            String texto = Mensaje.textoEstricto(token, 0, token.length);
            if (texto.trim().isEmpty()) { throw new IOException("Token invalido."); }
            return texto;
        } catch (IllegalArgumentException ex) { throw new IOException("Solicitud de bitacora invalida.", ex); }
        finally { if (token != null) { Arrays.fill(token, (byte) 0); } }
    }

    public static byte[] codificar(List<RegistroBitacora> registros, int maximoRespuesta) throws IOException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        byte[] cantidad = base64(Integer.toString(registros.size())).getBytes(StandardCharsets.US_ASCII);
        if (!cabeEnRespuesta(cantidad.length, maximoRespuesta)) { throw new IOException("Bitacora demasiado grande."); }
        salida.write(cantidad, 0, cantidad.length);
        for (RegistroBitacora r : registros) {
            String fila = base64(Long.toString(r.getIdEvento())) + "|" + base64(r.getFechaEvento())
                    + "|" + base64(r.getIdUsuario() == null ? "" : r.getIdUsuario().toString())
                    + "|" + base64(r.getUsernameActor()) + "|" + base64(r.getAccion())
                    + "|" + base64(r.getRecurso()) + "|" + base64(r.getResultado())
                    + "|" + base64(r.getDetalle()) + "|" + base64(r.getHashAnterior()) + "|" + base64(r.getHashActual());
            byte[] codificada = base64(fila).getBytes(StandardCharsets.US_ASCII);
            if (!cabeEnRespuesta((long) salida.size() + 1 + codificada.length, maximoRespuesta)) {
                throw new IOException("Bitacora demasiado grande.");
            }
            salida.write('|');
            salida.write(codificada, 0, codificada.length);
        }
        return salida.toByteArray();
    }

    public static boolean cabeEnRespuesta(long bytes, int maximo) {
        if (bytes < 0 || bytes > maximo) { return false; }
        long encabezado = "1|00000000-0000-0000-0000-000000000000|CONSULTAR_BITACORA|200|".length();
        long mensaje = encabezado + 4 * ((bytes + 2) / 3);
        long cifrado = 25 + 4 * ((mensaje + 16 + 2) / 3);
        return cifrado <= maximo;
    }

    private static String base64(String texto) {
        return Base64.getEncoder().encodeToString(texto.getBytes(StandardCharsets.UTF_8));
    }
}
