package securevault.cliente.seguridad;

import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public final class SecretoTemporalTest {

    private SecretoTemporalTest() {
    }

    public static void main(String[] args) throws Exception {
        permitePrimerUso();
        rechazaSegundoUso();
        borraContenidoTrasUsarlo();
        borraContenidoSiLaAccionFalla();
        cerrarSinUsarImpideElUso();
        permiteCerrarVariasVeces();
        conservaUnaCopiaIndependiente();
        rechazaEntradasInvalidas();
        rechazaAccionNulaSinConsumirElSecreto();
        permiteUnSoloUsoConcurrente();
        System.out.println("Pruebas de SecretoTemporal superadas: 10.");
    }

    private static void permitePrimerUso() {
        char[] origen = {'1', '2', '3', '4'};
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            Arrays.fill(origen, '\0');
            secreto.usar(contenido -> comprobar(
                    Arrays.equals(contenido, new char[] {'1', '2', '3', '4'}),
                    "El primer uso no recibio el contenido esperado."));
        }
    }

    private static void rechazaSegundoUso() {
        char[] origen = {'1'};
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            Arrays.fill(origen, '\0');
            secreto.usar(contenido -> comprobar(contenido.length == 1,
                    "El contenido tiene una longitud incorrecta."));
            comprobarExcepcion(IllegalStateException.class,
                    () -> secreto.usar(contenido -> {
                        throw new AssertionError("Se ejecuto una segunda accion.");
                    }));
        }
    }

    private static void borraContenidoTrasUsarlo() {
        char[] origen = {'1', '2'};
        AtomicReference<char[]> observado = new AtomicReference<>();
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            Arrays.fill(origen, '\0');
            secreto.usar(observado::set);
            comprobarBorrado(observado.get());
        }
    }

    private static void borraContenidoSiLaAccionFalla() {
        char[] origen = {'1', '2'};
        AtomicReference<char[]> observado = new AtomicReference<>();
        IllegalArgumentException fallo = new IllegalArgumentException("Fallo de prueba.");
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            Arrays.fill(origen, '\0');
            try {
                secreto.usar(contenido -> {
                    observado.set(contenido);
                    throw fallo;
                });
                throw new AssertionError("La accion no propago el fallo.");
            } catch (IllegalArgumentException ex) {
                comprobar(ex == fallo, "Se reemplazo la excepcion de la accion.");
            }
            comprobarBorrado(observado.get());
            comprobarExcepcion(IllegalStateException.class,
                    () -> secreto.usar(observado::set));
        }
    }

    private static void cerrarSinUsarImpideElUso() {
        char[] origen = {'1'};
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            Arrays.fill(origen, '\0');
            secreto.close();
            comprobarExcepcion(IllegalStateException.class,
                    () -> secreto.usar(contenido -> {
                        throw new AssertionError("Se utilizo un secreto cerrado.");
                    }));
        }
    }

    private static void permiteCerrarVariasVeces() {
        char[] origen = {'1'};
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            Arrays.fill(origen, '\0');
            secreto.close();
            secreto.close();
        }

        origen = new char[] {'2'};
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            Arrays.fill(origen, '\0');
            secreto.usar(contenido -> comprobar(contenido.length == 1,
                    "El contenido tiene una longitud incorrecta."));
            secreto.close();
            secreto.close();
        }
    }

    private static void conservaUnaCopiaIndependiente() {
        char[] origen = {'1', '2'};
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            origen[0] = '9';
            Arrays.fill(origen, '\0');
            secreto.usar(contenido -> comprobar(
                    Arrays.equals(contenido, new char[] {'1', '2'}),
                    "El arreglo original modifico el contenido del contenedor."));
        }
    }

    private static void rechazaEntradasInvalidas() {
        comprobarExcepcion(IllegalArgumentException.class,
                () -> new SecretoTemporal(null));
        comprobarExcepcion(IllegalArgumentException.class,
                () -> new SecretoTemporal(new char[0]));
    }

    private static void rechazaAccionNulaSinConsumirElSecreto() {
        char[] origen = {'1'};
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            Arrays.fill(origen, '\0');
            comprobarExcepcion(NullPointerException.class, () -> secreto.usar(null));
            secreto.usar(contenido -> comprobar(contenido.length == 1,
                    "La accion nula consumio el secreto."));
        }
    }

    private static void permiteUnSoloUsoConcurrente() throws Exception {
        char[] origen = {'1'};
        CountDownLatch inicio = new CountDownLatch(1);
        AtomicInteger usos = new AtomicInteger();
        ExecutorService ejecutor = Executors.newFixedThreadPool(2);
        try (SecretoTemporal secreto = new SecretoTemporal(origen)) {
            Arrays.fill(origen, '\0');
            Callable<Boolean> intento = () -> {
                comprobar(inicio.await(5, TimeUnit.SECONDS),
                        "No se habilitaron los intentos concurrentes.");
                try {
                    secreto.usar(contenido -> usos.incrementAndGet());
                    return true;
                } catch (IllegalStateException ex) {
                    return false;
                }
            };
            Future<Boolean> primero = ejecutor.submit(intento);
            Future<Boolean> segundo = ejecutor.submit(intento);
            inicio.countDown();
            boolean primerResultado = primero.get(5, TimeUnit.SECONDS);
            boolean segundoResultado = segundo.get(5, TimeUnit.SECONDS);
            comprobar(primerResultado != segundoResultado,
                    "Debe aceptarse exactamente un intento concurrente.");
            comprobar(usos.get() == 1, "La accion se ejecuto mas de una vez.");
        } finally {
            ejecutor.shutdownNow();
        }
    }

    private static void comprobarBorrado(char[] contenido) {
        comprobar(contenido != null, "La accion no recibio un arreglo.");
        for (char caracter : contenido) {
            comprobar(caracter == '\0', "El contenido no quedo borrado.");
        }
    }

    private static void comprobarExcepcion(
            Class<? extends RuntimeException> tipo, Runnable accion) {
        try {
            accion.run();
        } catch (RuntimeException ex) {
            comprobar(tipo.isInstance(ex), "Se obtuvo un tipo de excepcion distinto.");
            return;
        }
        throw new AssertionError("No se obtuvo la excepcion esperada.");
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) {
            throw new AssertionError(mensaje);
        }
    }
}
