package securevault.servidor.dominio;

public final class DocumentoRespaldo {

    public static final int TAMANO_MAXIMO_BYTES = 2097152;
    private static final int LONGITUD_MAXIMA_NOMBRE = 150;

    private final String nombre;
    private final String tipo;
    private final byte[] contenido;

    public DocumentoRespaldo(String nombre, String tipo, byte[] contenido) {
        validarNombre(nombre);
        validarTipo(tipo);
        validarContenido(tipo, contenido);
        this.nombre = nombre;
        this.tipo = tipo;
        this.contenido = contenido.clone();
    }

    public String getNombre() {
        return nombre;
    }

    public String getTipo() {
        return tipo;
    }

    public byte[] getContenido() {
        return contenido.clone();
    }

    public int getTamanoBytes() {
        return contenido.length;
    }

    private static void validarNombre(String nombre) {
        if (nombre == null || nombre.isEmpty() || nombre.length() > LONGITUD_MAXIMA_NOMBRE
                || nombre.trim().isEmpty()
                || nombre.contains("/") || nombre.contains("\\") || nombre.contains("..")) {
            throw new IllegalArgumentException("Nombre de documento invalido.");
        }
        for (int i = 0; i < nombre.length(); i++) {
            char c = nombre.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new IllegalArgumentException("Nombre de documento con caracteres no permitidos.");
            }
        }
    }

    private static void validarTipo(String tipo) {
        if (!("pdf".equals(tipo) || "jpg".equals(tipo) || "png".equals(tipo))) {
            throw new IllegalArgumentException("Tipo de documento no permitido.");
        }
    }

    private static void validarContenido(String tipo, byte[] contenido) {
        if (contenido == null || contenido.length == 0 || contenido.length > TAMANO_MAXIMO_BYTES) {
            throw new IllegalArgumentException("Tamano de documento fuera del rango permitido.");
        }
        if ("pdf".equals(tipo) && !esPdf(contenido)) {
            throw new IllegalArgumentException("El contenido no corresponde a un archivo PDF valido.");
        }
        if ("jpg".equals(tipo) && !esJpg(contenido)) {
            throw new IllegalArgumentException("El contenido no corresponde a una imagen JPG valida.");
        }
        if ("png".equals(tipo) && !esPng(contenido)) {
            throw new IllegalArgumentException("El contenido no corresponde a una imagen PNG valida.");
        }
    }

    private static boolean esPdf(byte[] b) {
        return b.length >= 5
                && b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F' && b[4] == '-';
    }

    private static boolean esJpg(byte[] b) {
        return b.length >= 3
                && (b[0] & 0xFF) == 0xFF && (b[1] & 0xFF) == 0xD8 && (b[2] & 0xFF) == 0xFF;
    }

    private static boolean esPng(byte[] b) {
        return b.length >= 8
                && (b[0] & 0xFF) == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G'
                && b[4] == 0x0D && b[5] == 0x0A && b[6] == 0x1A && b[7] == 0x0A;
    }
}
