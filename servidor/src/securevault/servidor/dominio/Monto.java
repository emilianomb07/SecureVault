package securevault.servidor.dominio;

import java.math.BigDecimal;
import java.util.regex.Pattern;
import securevault.servidor.protocolo.Firmas;

public final class Monto {

    private static final Pattern PATRON = Pattern.compile("^[0-9]{1,12}\\.[0-9]{2}$");
    private static final BigDecimal MAXIMO = new BigDecimal("999999999999.99");

    private final BigDecimal valor;
    private final String textoExacto;

    public Monto(String texto) {
        if (texto == null || !PATRON.matcher(texto).matches()) {
            throw new IllegalArgumentException("Formato de monto invalido.");
        }
        BigDecimal numero;
        try {
            numero = new BigDecimal(texto);
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Monto numerico invalido.", ex);
        }
        if (numero.compareTo(BigDecimal.ZERO) <= 0 || numero.compareTo(MAXIMO) > 0) {
            throw new IllegalArgumentException("El monto esta fuera del rango permitido.");
        }
        String canonico = Firmas.formatearMonto(numero);
        if (!canonico.equals(texto)) {
            throw new IllegalArgumentException("El monto debe coincidir con su formato canonico.");
        }
        this.valor = numero;
        this.textoExacto = texto;
    }

    public BigDecimal getValor() {
        return valor;
    }

    public String getTextoExacto() {
        return textoExacto;
    }
}
