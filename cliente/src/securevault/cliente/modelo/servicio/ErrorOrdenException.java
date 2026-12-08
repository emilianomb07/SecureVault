package securevault.cliente.modelo.servicio;

import java.io.IOException;

public final class ErrorOrdenException extends IOException {

    private static final long serialVersionUID = 1L;
    private final int estado;

    public ErrorOrdenException(int estado, String codigo) {
        super(mensaje(estado, codigo));
        this.estado = estado;
    }

    public int getEstado() { return estado; }

    private static String mensaje(int estado, String codigo) {
        if (estado == 401) { return "La sesión ya no es válida. Inicia sesión nuevamente."; }
        if (estado == 403) { return "No tienes permiso para realizar esta operación."; }
        if (estado == 404) { return "La orden o el documento no están disponibles. Actualiza la lista."; }
        if ("FIRMA_INVALIDA".equals(codigo) || "LLAVE_PUBLICA_NO_CONFIGURADA".equals(codigo)) {
            return "El servidor no aceptó la firma. Revisa la llave asignada al usuario.";
        }
        if (estado == 400) { return "El servidor rechazó los datos o documentos. Revisa la orden."; }
        return "No se pudo confirmar el registro. Verifica si se guardó antes de enviarlo nuevamente.";
    }
}
