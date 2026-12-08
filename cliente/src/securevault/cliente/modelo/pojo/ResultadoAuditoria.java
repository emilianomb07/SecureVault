package securevault.cliente.modelo.pojo;

import java.util.Objects;

public final class ResultadoAuditoria {

    private final RegistroBitacora registro;
    private final boolean valido;
    private final String motivo;

    public ResultadoAuditoria(RegistroBitacora registro, boolean valido, String motivo) {
        this.registro = Objects.requireNonNull(registro, "El registro es obligatorio.");
        this.motivo = Objects.requireNonNull(motivo, "El motivo es obligatorio.");
        if (motivo.codePointCount(0, motivo.length()) > 300 || (valido ? !motivo.isEmpty() : motivo.trim().isEmpty())) {
            throw new IllegalArgumentException("Resultado de auditoría inválido.");
        }
        this.valido = valido;
    }

    public RegistroBitacora getRegistro() { return registro; }
    public boolean esValido() { return valido; }
    public String getMotivo() { return motivo; }
}
