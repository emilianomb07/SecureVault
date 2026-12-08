package securevault.cliente.modelo.pojo;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class OrdenRegistro {

    private final String monto;
    private final String beneficiario;
    private final String descripcion;
    private final List<DocumentoAdjunto> documentos;

    public OrdenRegistro(String monto, String beneficiario, String descripcion, List<DocumentoAdjunto> documentos) {
        if (monto == null || !monto.trim().matches("[0-9]{1,12}(\\.[0-9]{1,2})?")) {
            throw new IllegalArgumentException("Introduce un monto positivo con hasta dos decimales, sin comas.");
        }
        BigDecimal numero = new BigDecimal(monto.trim());
        if (numero.signum() <= 0 || numero.compareTo(new BigDecimal("999999999999.99")) > 0) {
            throw new IllegalArgumentException("El monto está fuera del rango permitido.");
        }
        validarTexto(beneficiario, 150, false, "beneficiario");
        validarTexto(descripcion, 500, true, "descripción");
        if (documentos == null || documentos.isEmpty() || documentos.size() > 5 || documentos.contains(null)) {
            throw new IllegalArgumentException("Adjunta entre uno y cinco documentos de respaldo.");
        }
        this.monto = numero.setScale(2, RoundingMode.UNNECESSARY).toPlainString();
        this.beneficiario = beneficiario;
        this.descripcion = descripcion;
        this.documentos = Collections.unmodifiableList(new ArrayList<>(documentos));
    }

    private static void validarTexto(String texto, int maximo, boolean permiteSaltos, String campo) {
        if (texto == null || texto.trim().isEmpty() || texto.length() > maximo) {
            throw new IllegalArgumentException("Introduce " + campo + " de hasta " + maximo + " caracteres.");
        }
        for (char c : texto.toCharArray()) {
            if (c == 127 || (c < 32 && !(permiteSaltos && (c == '\n' || c == '\r' || c == '\t')))) {
                throw new IllegalArgumentException("La información de " + campo + " contiene caracteres no permitidos.");
            }
        }
    }

    public String getMonto() { return monto; }
    public String getBeneficiario() { return beneficiario; }
    public String getDescripcion() { return descripcion; }
    public List<DocumentoAdjunto> getDocumentos() { return documentos; }
}
