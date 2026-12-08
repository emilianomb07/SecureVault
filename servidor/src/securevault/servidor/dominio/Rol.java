package securevault.servidor.dominio;

public enum Rol {

    OPERADOR,
    AUTORIZADOR,
    AUDITOR;

    public static Rol desdeTexto(String valor) {
        if (valor == null) {
            throw new IllegalArgumentException("El rol es obligatorio.");
        }
        for (Rol rol : values()) {
            if (rol.name().equals(valor)) {
                return rol;
            }
        }
        throw new IllegalArgumentException("Rol no reconocido.");
    }
}
