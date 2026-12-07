package securevault.proxy;

import securevault.proxy.seguridad.LimitadorPeticiones;

public class LimitadorPeticionesTest {

    private static int fallas = 0;

    public static void main(String[] args) throws InterruptedException {
        LimitadorPeticiones limitador = new LimitadorPeticiones(5);
        esperarInicioDeSegundo();

        for (int i = 1; i <= 5; i++) {
            verificar("Peticion " + i + " del mismo segundo se permite", limitador.permitir("10.0.0.1"));
        }
        verificar("La sexta peticion del mismo segundo se rechaza", !limitador.permitir("10.0.0.1"));
        verificar("Otra IP no se ve afectada", limitador.permitir("10.0.0.2"));

        Thread.sleep(1100);
        verificar("Al segundo siguiente se permite otra vez", limitador.permitir("10.0.0.1"));

        System.out.println(fallas == 0 ? "TODAS LAS PRUEBAS PASARON" : fallas + " PRUEBA(S) FALLARON");
    }

    private static void esperarInicioDeSegundo() throws InterruptedException {
        long resto = 1000 - (System.currentTimeMillis() % 1000);
        Thread.sleep(resto + 50);
    }

    private static void verificar(String descripcion, boolean resultado) {
        System.out.println((resultado ? "[PASA] " : "[FALLA] ") + descripcion);
        if (!resultado) {
            fallas++;
        }
    }
}
