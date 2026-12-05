package securevault.servidor.protocolo;

import java.io.IOException;

public final class TramaDemasiadoGrandeException extends IOException {

    private static final long serialVersionUID = 1L;

    public TramaDemasiadoGrandeException(String mensaje) {
        super(mensaje);
    }
}
