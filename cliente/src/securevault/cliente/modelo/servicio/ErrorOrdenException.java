package securevault.cliente.modelo.servicio;

import java.io.IOException;

public final class ErrorOrdenException extends IOException {

    private static final long serialVersionUID = 1L;
    private final int estado;
    private final String codigo;

    public ErrorOrdenException(int estado, String codigo) {
        super(mensaje(estado, codigo));
        this.estado = estado;
        this.codigo = codigo;
    }

    public int getEstado() { return estado; }
    public String getCodigo() { return codigo; }

    private static String mensaje(int estado, String codigo) {
        if ("CODIGO_INCORRECTO".equals(codigo)) { return "El código es incorrecto. Intenta nuevamente."; }
        if ("CODIGO_EXPIRADO".equals(codigo) || "CODIGO_NO_DISPONIBLE".equals(codigo)) { return "El código expiró o no está disponible. Solicita uno nuevo."; }
        if ("INTENTOS_AGOTADOS".equals(codigo)) { return "Se agotaron los intentos. Solicita un código nuevo."; }
        if ("CODIGO_UTILIZADO".equals(codigo)) { return "El código ya fue utilizado. Solicita uno nuevo."; }
        if ("ORDEN_YA_RESUELTA".equals(codigo)) { return "La orden ya fue resuelta. Actualiza la lista."; }
        if ("FIRMA_SOLICITANTE_INVALIDA".equals(codigo)) { return "La firma del solicitante no es válida. Puedes rechazar la orden."; }
        if ("FIRMA_AUTORIZADOR_INVALIDA".equals(codigo)) { return "La firma de resolución no fue aceptada. Revisa la llave asignada al usuario."; }
        if ("AUTOAUTORIZACION_PROHIBIDA".equals(codigo)) { return "No puedes resolver una orden que tú registraste."; }
        if ("CORREO_NO_DISPONIBLE".equals(codigo)) { return "No se pudo enviar el código por correo. Intenta más tarde."; }
        if ("ORDEN_NO_ENCONTRADA".equals(codigo)) { return "La orden no está disponible. Actualiza la lista."; }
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
