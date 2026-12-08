package securevault.servidor.dominio;

public enum Decision {

    AUTORIZAR("AUTORIZADA"),
    RECHAZAR("RECHAZADA");

    private final String estadoResultante;

    Decision(String estadoResultante) {
        this.estadoResultante = estadoResultante;
    }

    public String getEstadoResultante() {
        return estadoResultante;
    }

    public static Decision desdeTexto(String valor) {
        if (valor == null) {
            throw new IllegalArgumentException("La decision es obligatoria.");
        }
        for (Decision decision : values()) {
            if (decision.name().equals(valor)) {
                return decision;
            }
        }
        throw new IllegalArgumentException("Decision no reconocida.");
    }
}
