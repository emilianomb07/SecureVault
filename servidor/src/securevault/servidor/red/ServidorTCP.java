package securevault.servidor.red;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.operaciones.Despachador;
import securevault.servidor.operaciones.ServicioSesion;
import securevault.servidor.protocolo.Llaves;

public final class ServidorTCP implements AutoCloseable {

    private final Configuracion configuracion;
    private final ServerSocket escucha;
    private final PrivateKey privada;
    private final byte[] psk;
    private final ThreadPoolExecutor trabajadores;
    private final Set<Socket> conexiones = ConcurrentHashMap.newKeySet();
    private final Despachador despachador;
    private volatile boolean cerrado;

    public ServidorTCP(Configuracion configuracion) throws IOException, GeneralSecurityException {
        this(configuracion, null);
    }

    public ServidorTCP(Configuracion configuracion, ServicioSesion sesiones)
            throws IOException, GeneralSecurityException {
        this.configuracion = configuracion;
        despachador = new Despachador(configuracion, sesiones);
        configuracion.validarComunicacion();
        privada = Llaves.cargarPrivada(Paths.get(configuracion.getLlavePrivadaServidorRuta()));
        psk = configuracion.getPskBytes();
        escucha = new ServerSocket();
        try {
            escucha.bind(new InetSocketAddress(configuracion.getIpEscucha(), configuracion.getPuerto()));
        } catch (IOException ex) {
            escucha.close();
            throw ex;
        }
        int maximo = configuracion.getMaximoConexiones();
        trabajadores = new ThreadPoolExecutor(maximo, maximo, 0, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<Runnable>(configuracion.getConexionesEnEspera()));
    }

    public void escuchar() throws IOException {
        while (!cerrado) {
            Socket cliente;
            try {
                cliente = escucha.accept();
            } catch (SocketException ex) {
                if (cerrado) {
                    return;
                }
                throw ex;
            }
            conexiones.add(cliente);
            try {
                trabajadores.execute(() -> {
                    try {
                        new ManejadorConexion(cliente, configuracion, privada, psk, despachador).run();
                    } finally {
                        conexiones.remove(cliente);
                    }
                });
            } catch (RejectedExecutionException ex) {
                conexiones.remove(cliente);
                cliente.close();
            }
        }
    }

    @Override
    public void close() throws IOException {
        cerrado = true;
        try {
            escucha.close();
        } finally {
            trabajadores.shutdownNow();
            for (Socket conexion : conexiones) {
                try {
                    conexion.close();
                } catch (IOException ex) {
                    System.err.println("[SERVIDOR] No se pudo cerrar una conexion.");
                }
            }
        }
    }
}
