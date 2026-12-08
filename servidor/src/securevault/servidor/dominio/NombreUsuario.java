package securevault.servidor.dominio;

import java.util.regex.Pattern;

public final class NombreUsuario {

    private static final Pattern PATRON = Pattern.compile("^[a-zA-Z0-9._-]{3,50}$");

    private final String valor;

    public NombreUsuario(String valor) {
        if (valor == null || !PATRON.matcher(valor).matches()) {
            throw new IllegalArgumentException("Nombre de usuario invalido.");
        }
        this.valor = valor;
    }

    public String getValor() {
        return valor;
    }
}
