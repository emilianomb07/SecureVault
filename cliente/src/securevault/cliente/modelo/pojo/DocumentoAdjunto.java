package securevault.cliente.modelo.pojo;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Locale;

public final class DocumentoAdjunto {

    public static final int TAMANO_MAXIMO_BYTES = 2097152;
    private final String nombre;
    private final String tipo;
    private final byte[] contenido;

    public DocumentoAdjunto(String nombre, byte[] contenido) {
        if (nombre == null || nombre.trim().isEmpty() || nombre.length() > 150
                || nombre.contains("/") || nombre.contains("\\") || nombre.contains("..")) {
            throw new IllegalArgumentException("El nombre del documento no es válido.");
        }
        for (char c : nombre.toCharArray()) {
            if (c < 32 || c == 127) { throw new IllegalArgumentException("El nombre del documento no es válido."); }
        }
        this.tipo = tipo(nombre);
        if (contenido == null || contenido.length == 0 || contenido.length > TAMANO_MAXIMO_BYTES) {
            throw new IllegalArgumentException("Cada documento debe contener datos y medir como máximo 2 MB.");
        }
        if (!corresponde(tipo, contenido)) {
            throw new IllegalArgumentException("El contenido de " + nombre + " no corresponde a su tipo.");
        }
        this.nombre = nombre;
        this.contenido = contenido.clone();
    }

    public static DocumentoAdjunto cargar(Path ruta) throws IOException {
        long tamano = Files.size(ruta);
        if (tamano <= 0 || tamano > TAMANO_MAXIMO_BYTES) {
            throw new IllegalArgumentException("Cada documento debe contener datos y medir como máximo 2 MB.");
        }
        tipo(ruta.getFileName().toString());
        byte[] buffer = new byte[TAMANO_MAXIMO_BYTES + 1];
        byte[] datos = null;
        try (InputStream entrada = Files.newInputStream(ruta)) {
            int cantidad = 0;
            while (cantidad < buffer.length) {
                int leidos = entrada.read(buffer, cantidad, buffer.length - cantidad);
                if (leidos == -1) { break; }
                cantidad += leidos;
            }
            if (cantidad > TAMANO_MAXIMO_BYTES) {
                throw new IllegalArgumentException("El documento supera los 2 MB permitidos.");
            }
            datos = Arrays.copyOf(buffer, cantidad);
            return new DocumentoAdjunto(ruta.getFileName().toString(), datos);
        } finally {
            Arrays.fill(buffer, (byte) 0);
            if (datos != null) { Arrays.fill(datos, (byte) 0); }
        }
    }

    private static String tipo(String nombre) {
        int punto = nombre.lastIndexOf('.');
        String extension = punto < 0 ? "" : nombre.substring(punto + 1).toLowerCase(Locale.ROOT);
        if ("jpeg".equals(extension)) { extension = "jpg"; }
        if (!("pdf".equals(extension) || "jpg".equals(extension) || "png".equals(extension))) {
            throw new IllegalArgumentException("Solo se admiten documentos PDF, JPG y PNG.");
        }
        return extension;
    }

    private static boolean corresponde(String tipo, byte[] datos) {
        if ("pdf".equals(tipo)) {
            return datos.length >= 5 && datos[0] == '%' && datos[1] == 'P'
                    && datos[2] == 'D' && datos[3] == 'F' && datos[4] == '-';
        }
        if ("jpg".equals(tipo)) {
            return datos.length >= 3 && (datos[0] & 255) == 255 && (datos[1] & 255) == 216
                    && (datos[2] & 255) == 255;
        }
        byte[] cabecera = {(byte) 137, 'P', 'N', 'G', 13, 10, 26, 10};
        if (datos.length < cabecera.length) { return false; }
        for (int i = 0; i < cabecera.length; i++) { if (datos[i] != cabecera[i]) { return false; } }
        return true;
    }

    public String getNombre() { return nombre; }
    public String getTipo() { return tipo; }
    public int getTamanoBytes() { return contenido.length; }
    public byte[] getContenido() { return contenido.clone(); }
}
