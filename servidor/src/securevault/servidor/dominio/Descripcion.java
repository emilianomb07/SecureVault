package securevault.servidor.dominio;

public final class Descripcion {

    private static final int LONGITUD_MAXIMA = 500;

    private final String valor;

    public Descripcion(String valor) {
        if (valor == null || valor.isEmpty() || valor.length() > LONGITUD_MAXIMA
                || valor.trim().isEmpty()) {
            throw new IllegalArgumentException("Descripcion invalida.");
        }
        for (int i = 0; i < valor.length(); i++) {
            char c = valor.charAt(i);
            if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7F) {
                throw new IllegalArgumentException("La descripcion contiene caracteres de control.");
            }
        }
        this.valor = valor;
    }

    public String getValor() {
        return valor;
    }
}
