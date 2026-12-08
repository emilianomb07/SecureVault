package securevault.cliente.modelo.pojo;

public enum Decision {
    AUTORIZAR("AUTORIZADA"),
    RECHAZAR("RECHAZADA");

    private final String estadoResultante;
    Decision(String estadoResultante) { this.estadoResultante = estadoResultante; }
    public String getEstadoResultante() { return estadoResultante; }
}
