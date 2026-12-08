package securevault.cliente.modelo.servicio;

import java.io.IOException;

public final class ErrorBitacoraException extends IOException {

    private static final long serialVersionUID = 1L;
    private final int estado;
    private final String codigo;

    public ErrorBitacoraException(int estado, String codigo) {
        super(mensaje(estado));
        this.estado = estado;
        this.codigo = codigo;
    }

    public int getEstado() { return estado; }
    public String getCodigo() { return codigo; }

    private static String mensaje(int estado) {
        if (estado == 401) { return "La sesión ya no es válida. Inicia sesión nuevamente."; }
        if (estado == 403) { return "No tienes permiso para acceder a la bitácora."; }
        if (estado == 413) { return "La bitácora completa supera el tamaño de respuesta permitido. No se recibieron resultados nuevos."; }
        if (estado == 400) { return "El servidor rechazó la solicitud de bitácora."; }
        return "No se pudo completar la operación de bitácora. Intenta nuevamente en unos minutos.";
    }
}
