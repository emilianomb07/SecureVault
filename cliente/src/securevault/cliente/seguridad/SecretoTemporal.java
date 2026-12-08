package securevault.cliente.seguridad;

import java.util.Arrays;
import java.util.Objects;
import java.util.function.Consumer;

public final class SecretoTemporal implements AutoCloseable {

    private char[] contenido;

    public SecretoTemporal(char[] contenido) {
        if (contenido == null || contenido.length == 0) {
            throw new IllegalArgumentException("El secreto no puede ser nulo ni estar vacio.");
        }
        this.contenido = Arrays.copyOf(contenido, contenido.length);
    }

    public synchronized void usar(Consumer<char[]> accion) {
        Objects.requireNonNull(accion, "La accion es obligatoria.");
        if (contenido == null) {
            throw new IllegalStateException("El secreto ya no esta disponible.");
        }

        char[] secreto = contenido;
        contenido = null;
        try {
            accion.accept(secreto);
        } finally {
            Arrays.fill(secreto, '\0');
        }
    }

    public synchronized <T> T usarConResultado(Operacion<T> accion) throws Exception {
        Objects.requireNonNull(accion, "La accion es obligatoria.");
        if (contenido == null) { throw new IllegalStateException("El secreto ya no esta disponible."); }
        char[] secreto = contenido;
        contenido = null;
        try { return accion.ejecutar(secreto); }
        finally { Arrays.fill(secreto, '\0'); }
    }

    @FunctionalInterface
    public interface Operacion<T> {
        T ejecutar(char[] contenido) throws Exception;
    }

    @Override
    public synchronized void close() {
        if (contenido != null) {
            Arrays.fill(contenido, '\0');
            contenido = null;
        }
    }
}
