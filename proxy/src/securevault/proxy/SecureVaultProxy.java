package securevault.proxy;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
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

        try (ServerSocket servidorSocket = new ServerSocket(configuracion.getPuerto())) {
            System.out.println("[PROXY] Escuchando en el puerto " + configuracion.getPuerto()
                    + ", reenviando a " + configuracion.getServidorIp() + ":"
                    + configuracion.getServidorPuerto());
            while (true) {
                Socket cliente = servidorSocket.accept();
                new Thread(new ManejadorConexion(cliente, configuracion, limitador)).start();
            }
        } catch (IOException ex) {
            System.err.println("[PROXY] No se pudo abrir el puerto "
                    + configuracion.getPuerto() + ": " + ex.getMessage());
        }
    }
}
