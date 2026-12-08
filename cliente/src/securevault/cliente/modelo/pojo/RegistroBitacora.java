package securevault.cliente.modelo.pojo;

import java.util.Objects;

public final class RegistroBitacora {

    private final long idEvento;
    private final String fechaEvento;
    private final Integer idUsuario;
    private final String usernameActor;
    private final String accion;
    private final String recurso;
    private final String resultado;
    private final String detalle;
    private final String hashAnterior;
    private final String hashActual;

    public RegistroBitacora(long idEvento, String fechaEvento, Integer idUsuario, String usernameActor,
            String accion, String recurso, String resultado, String detalle, String hashAnterior, String hashActual) {
        if (idEvento <= 0 || (idUsuario != null && idUsuario <= 0)) {
            throw new IllegalArgumentException("Identificador de bitácora inválido.");
        }
        this.idEvento = idEvento;
        this.fechaEvento = texto(fechaEvento, 30);
        this.idUsuario = idUsuario;
        this.usernameActor = texto(usernameActor, 50);
        this.accion = texto(accion, 60);
        this.recurso = texto(recurso, 80);
        this.resultado = texto(resultado, 30);
        this.detalle = texto(detalle, 500);
        this.hashAnterior = texto(hashAnterior, 64);
        this.hashActual = texto(hashActual, 64);
    }

    private static String texto(String valor, int maximo) {
        Objects.requireNonNull(valor, "El campo de bitácora es obligatorio.");
        if (valor.codePointCount(0, valor.length()) > maximo) { throw new IllegalArgumentException("Campo de bitácora demasiado largo."); }
        return valor;
    }

    public long getIdEvento() { return idEvento; }
    public String getFechaEvento() { return fechaEvento; }
    public Integer getIdUsuario() { return idUsuario; }
    public String getUsernameActor() { return usernameActor; }
    public String getAccion() { return accion; }
    public String getRecurso() { return recurso; }
    public String getResultado() { return resultado; }
    public String getDetalle() { return detalle; }
    public String getHashAnterior() { return hashAnterior; }
    public String getHashActual() { return hashActual; }
}
