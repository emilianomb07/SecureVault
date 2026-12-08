package securevault.cliente.modelo.servicio;

import java.io.IOException;

public final class ErrorSesionException extends IOException {

    private static final long serialVersionUID = 1L;
    private final int estado;

    public ErrorSesionException(int estado, String identificador) {
        super(mensaje(identificador));
        this.estado = estado;
    }

    public int getEstado() { return estado; }

    private static String mensaje(String identificador) {
        switch (identificador) {
            case "CREDENCIALES_INVALIDAS": return "El usuario o la contraseña son incorrectos.";
            case "CODIGO_INCORRECTO": return "El código es incorrecto. Intenta de nuevo.";
            case "CODIGO_EXPIRADO": return "El código expiró. Inicia sesión nuevamente.";
            case "INTENTOS_AGOTADOS": return "Se agotaron los intentos. Inicia sesión nuevamente.";
            case "CODIGO_UTILIZADO": return "El código ya fue utilizado. Inicia sesión nuevamente.";
            case "DESAFIO_INVALIDO": return "El intento de acceso no es válido. Inicia sesión nuevamente.";
            case "CORREO_NO_DISPONIBLE": return "No se pudo enviar el código por correo. Intenta más tarde.";
            default: return "No se pudo completar la operación. Intenta más tarde.";
        }
    }
}
