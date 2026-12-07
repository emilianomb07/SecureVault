package securevault.proxy.seguridad;

import java.util.HashMap;
import java.util.Map;

public final class LimitadorPeticiones {

    private final int limitePorSegundo;
    private final Map<String, Ventana> ventanasPorIp = new HashMap<>();

    public LimitadorPeticiones(int limitePorSegundo) {
        if (limitePorSegundo <= 0) {
            throw new IllegalArgumentException("El limite debe ser mayor que cero");
        }
        this.limitePorSegundo = limitePorSegundo;
    }

    public synchronized boolean permitir(String ip) {
        long segundoActual = System.currentTimeMillis() / 1000;
        Ventana ventana = ventanasPorIp.get(ip);
        if (ventana == null || ventana.segundo != segundoActual) {
            ventana = new Ventana(segundoActual);
            ventanasPorIp.put(ip, ventana);
        }
        ventana.peticiones++;
        return ventana.peticiones <= limitePorSegundo;
    }

    private static final class Ventana {

        private final long segundo;
        private int peticiones;

        private Ventana(long segundo) {
            this.segundo = segundo;
        }
    }
}
