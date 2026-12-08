package securevault.servidor.protocolo;

import java.io.IOException;
import java.util.Arrays;
import java.util.Base64;
import securevault.servidor.dominio.Decision;

public final class DatosResolucion implements AutoCloseable {

    private final String token;
    private final int idOrden;
    private final Decision decision;
    private final long fecha;
    private final char[] codigo;
    private final String firma;

    private DatosResolucion(String token, int idOrden, Decision decision, long fecha, char[] codigo, String firma) {
        this.token = token;
        this.idOrden = idOrden;
        this.decision = decision;
        this.fecha = fecha;
        this.codigo = codigo;
        this.firma = firma;
    }

    public static DatosResolucion leer(byte[] contenido) throws IOException {
        if (contenido == null || contenido.length == 0 || contenido.length > 16384) {
            throw new IOException("Datos de resolucion invalidos.");
        }
        int[] separadores = Mensaje.buscarSeparadores(contenido, 5);
        byte[] bytesCodigo = null;
        byte[] codigoBase64 = null;
        char[] codigo = null;
        try {
            String token = campo(contenido, 0, separadores[0], 4096);
            int id = Integer.parseInt(campo(contenido, separadores[0] + 1, separadores[1], 16));
            Decision decision = Decision.desdeTexto(campo(contenido, separadores[1] + 1, separadores[2], 16));
            long fecha = Long.parseLong(campo(contenido, separadores[2] + 1, separadores[3], 32));
            String firma = campo(contenido, separadores[4] + 1, contenido.length, 1024);
            if (token.isEmpty() || id <= 0 || fecha <= 0 || firma.isEmpty()
                    || separadores[4] - separadores[3] - 1 != 8) {
                throw new IOException("Datos de resolucion invalidos.");
            }
            codigoBase64 = Arrays.copyOfRange(contenido, separadores[3] + 1, separadores[4]);
            bytesCodigo = Base64.getDecoder().decode(codigoBase64);
            if (bytesCodigo.length != 6) { throw new IOException("Codigo invalido."); }
            codigo = new char[6];
            for (int i = 0; i < codigo.length; i++) {
                if (bytesCodigo[i] < '0' || bytesCodigo[i] > '9') { throw new IOException("Codigo invalido."); }
                codigo[i] = (char) bytesCodigo[i];
            }
            return new DatosResolucion(token, id, decision, fecha, codigo, firma);
        } catch (IOException | RuntimeException ex) {
            if (codigo != null) { Arrays.fill(codigo, '\0'); }
            if (ex instanceof IOException) { throw (IOException) ex; }
            throw new IOException("Datos de resolucion invalidos.", ex);
        } finally {
            if (bytesCodigo != null) { Arrays.fill(bytesCodigo, (byte) 0); }
            if (codigoBase64 != null) { Arrays.fill(codigoBase64, (byte) 0); }
        }
    }

    private static String campo(byte[] contenido, int inicio, int fin, int maximo) throws IOException {
        if (fin - inicio > ((maximo + 2) / 3) * 4) { throw new IOException("Campo demasiado grande."); }
        byte[] bytes = Base64.getDecoder().decode(Arrays.copyOfRange(contenido, inicio, fin));
        if (bytes.length > maximo) { throw new IOException("Campo demasiado grande."); }
        return Mensaje.textoEstricto(bytes, 0, bytes.length);
    }

    public String getToken() { return token; }
    public int getIdOrden() { return idOrden; }
    public Decision getDecision() { return decision; }
    public long getFecha() { return fecha; }
    public char[] getCodigo() { return codigo; }
    public String getFirma() { return firma; }
    @Override public void close() { Arrays.fill(codigo, '\0'); }
}
