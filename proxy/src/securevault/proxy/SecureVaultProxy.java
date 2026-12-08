package securevault.proxy;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import securevault.proxy.configuracion.Configuracion;
import securevault.proxy.red.ManejadorConexion;
import securevault.proxy.seguridad.LimitadorPeticiones;

public class SecureVaultProxy {

    public static void main(String[] args) {
        Configuracion configuracion;
        try {
            configuracion = Configuracion.cargar();
        } catch (IllegalStateException ex) {
            System.err.println("[PROXY] No se pudo iniciar: " + ex.getMessage());
            return;
        }

        LimitadorPeticiones limitador = new LimitadorPeticiones(
                configuracion.getLimitePeticionesPorSegundo());

        ThreadPoolExecutor trabajadores = new ThreadPoolExecutor(16, 16, 0,
                TimeUnit.MILLISECONDS, new ArrayBlockingQueue<Runnable>(16));
        try (ServerSocket servidorSocket = new ServerSocket(configuracion.getPuerto())) {
            System.out.println("[PROXY] Escuchando en el puerto " + configuracion.getPuerto()
                    + ", reenviando a " + configuracion.getServidorIp() + ":"
                    + configuracion.getServidorPuerto());
            while (true) {
                Socket cliente = servidorSocket.accept();
                try {
                    trabajadores.execute(new ManejadorConexion(cliente, configuracion, limitador));
                } catch (RejectedExecutionException ex) {
                    cliente.close();
                }
            }
        } catch (IOException ex) {
            System.err.println("[PROXY] No se pudo abrir el puerto "
                    + configuracion.getPuerto() + ": " + ex.getMessage());
        } finally {
            trabajadores.shutdownNow();
        }
    }
}
