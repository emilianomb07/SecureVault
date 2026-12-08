package securevault.servidor.dominio;

public final class Beneficiario {

    private static final int LONGITUD_MAXIMA = 150;

    private final String valor;

    public Beneficiario(String valor) {
        if (valor == null || valor.isEmpty() || valor.length() > LONGITUD_MAXIMA
                || valor.trim().isEmpty()) {
            throw new IllegalArgumentException("Beneficiario invalido.");
        }
        for (int i = 0; i < valor.length(); i++) {
            char c = valor.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new IllegalArgumentException("El beneficiario contiene caracteres de control.");
            }
        }
        this.valor = valor;
    }

    public String getValor() {
        return valor;
    }
}
