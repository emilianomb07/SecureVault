package securevault.cliente.modelo.pojo;

import java.math.BigDecimal;

public final class OrdenResumen {

    private final int id;
    private final String solicitante;
    private final String monto;
    private final String beneficiario;
    private final String estado;
    private final long fecha;

    public OrdenResumen(int id, String solicitante, String monto, String beneficiario, String estado, long fecha) {
        if (id <= 0 || solicitante == null || solicitante.isEmpty() || solicitante.length() > 50
                || monto == null || !monto.matches("[0-9]{1,12}\\.[0-9]{2}")
                || new BigDecimal(monto).signum() <= 0 || beneficiario == null || beneficiario.isEmpty()
                || beneficiario.length() > 150 || fecha <= 0
                || !("PENDIENTE".equals(estado) || "AUTORIZADA".equals(estado) || "RECHAZADA".equals(estado))) {
            throw new IllegalArgumentException("Resumen de orden inválido.");
        }
        this.id = id;
        this.solicitante = solicitante;
        this.monto = monto;
        this.beneficiario = beneficiario;
        this.estado = estado;
        this.fecha = fecha;
    }

    public int getId() { return id; }
    public String getSolicitante() { return solicitante; }
    public String getMonto() { return monto; }
    public String getBeneficiario() { return beneficiario; }
    public String getEstado() { return estado; }
    public long getFecha() { return fecha; }
}
