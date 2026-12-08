package securevault.servidor.protocolo;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import securevault.servidor.dominio.RegistroBitacora;
import securevault.servidor.dominio.ResultadoAuditoria;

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
        ByteArrayOutputStream salida = iniciar(registros.size(), maximoRespuesta, "CONSULTAR_BITACORA");
        for (RegistroBitacora r : registros) {
            agregar(salida, registro(r), maximoRespuesta, "CONSULTAR_BITACORA");
        }
        return salida.toByteArray();
    }

    public static byte[] codificarAuditoria(List<ResultadoAuditoria> resultados, int maximoRespuesta) throws IOException {
        ByteArrayOutputStream salida = iniciar(resultados.size(), maximoRespuesta, "VALIDAR_BITACORA");
        for (ResultadoAuditoria r : resultados) {
            String fila = registro(r.getRegistro()) + "|" + base64(r.esValido() ? "VALIDO" : "INVALIDO") + "|" + base64(r.getMotivo());
            agregar(salida, fila, maximoRespuesta, "VALIDAR_BITACORA");
        }
        return salida.toByteArray();
    }

    private static String registro(RegistroBitacora r) {
        return base64(Long.toString(r.getIdEvento())) + "|" + base64(r.getFechaEvento())
                    + "|" + base64(r.getIdUsuario() == null ? "" : r.getIdUsuario().toString())
                    + "|" + base64(r.getUsernameActor()) + "|" + base64(r.getAccion())
                    + "|" + base64(r.getRecurso()) + "|" + base64(r.getResultado())
                    + "|" + base64(r.getDetalle()) + "|" + base64(r.getHashAnterior()) + "|" + base64(r.getHashActual());
    }

    private static ByteArrayOutputStream iniciar(int cantidad, int maximo, String operacion) throws IOException {
        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        byte[] datos = base64(Integer.toString(cantidad)).getBytes(StandardCharsets.US_ASCII);
        if (!cabeEnRespuesta(datos.length, maximo, operacion)) { throw new IOException("Bitacora demasiado grande."); }
        salida.write(datos, 0, datos.length);
        return salida;
    }

    private static void agregar(ByteArrayOutputStream salida, String fila, int maximo, String operacion) throws IOException {
        byte[] codificada = base64(fila).getBytes(StandardCharsets.US_ASCII);
        if (!cabeEnRespuesta((long) salida.size() + 1 + codificada.length, maximo, operacion)) {
            throw new IOException("Bitacora demasiado grande.");
        }
        salida.write('|');
        salida.write(codificada, 0, codificada.length);
    }

    public static boolean cabeEnRespuesta(long bytes, int maximo) {
        return cabeEnRespuesta(bytes, maximo, "CONSULTAR_BITACORA");
    }

    public static boolean cabeEnRespuesta(long bytes, int maximo, String operacion) {
        if (bytes < 0 || bytes > maximo) { return false; }
        long encabezado = ("1|00000000-0000-0000-0000-000000000000|" + operacion + "|200|").getBytes(StandardCharsets.UTF_8).length;
        long mensaje = encabezado + 4 * ((bytes + 2) / 3);
        long cifrado = 25 + 4 * ((mensaje + 16 + 2) / 3);
        return cifrado <= maximo;
    }

    private static String base64(String texto) {
        return Base64.getEncoder().encodeToString(texto.getBytes(StandardCharsets.UTF_8));
    }
}
