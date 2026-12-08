package securevault.cliente.red;

import java.io.IOException;

public final class ErrorProxyException extends IOException {

    private static final long serialVersionUID = 1L;
    private final int codigo;

    public ErrorProxyException(int codigo) {
        super("El proxy rechazo la solicitud (" + codigo + ").");
        this.codigo = codigo;
    }

    public int getCodigo() { return codigo; }
}
