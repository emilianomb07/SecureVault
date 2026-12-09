package securevault.servidor.red;

import java.net.Socket;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.time.LocalTime;
import java.util.Arrays;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.operaciones.Despachador;
import securevault.servidor.protocolo.CifradoHibrido;
import securevault.servidor.protocolo.Mensaje;
import securevault.servidor.protocolo.SobreHmac;
import securevault.servidor.protocolo.Trama;

public final class ManejadorConexion implements Runnable {

    private final Socket socket;
    private final Configuracion configuracion;
    private final PrivateKey privada;
    private final byte[] psk;
    private final Despachador despachador;

    public ManejadorConexion(Socket socket, Configuracion configuracion,
            PrivateKey privada, byte[] psk, Despachador despachador) {
        this.socket = socket;
        this.configuracion = configuracion;
        this.privada = privada;
        this.psk = psk;
        this.despachador = despachador;
    }

    @Override
    public void run() {
        try (Socket conexion = socket) {
            conexion.setSoTimeout(configuracion.getTiempoEsperaConexionMs());
            DataInputStream entrada = new DataInputStream(conexion.getInputStream());
            byte[] sobre = Trama.leer(entrada, configuracion.getTramaMaximoBytes());
            byte[] paquete = SobreHmac.abrir(sobre, configuracion.getAccessKeyId(), psk);
            try (CifradoHibrido.Solicitud solicitud = CifradoHibrido.abrirSolicitud(
                    paquete, privada, configuracion.getRespuestaMaximoBytes())) {
                try (Mensaje mensaje = Mensaje.decodificar(solicitud.getContenido(),
                        configuracion.getRespuestaMaximoBytes());
                     Mensaje resultado = despachador.atender(mensaje)) {
                    byte[] respuesta = resultado.codificar();
                    try {
                        byte[] cifrado = solicitud.responder(respuesta);
                        if (cifrado.length > configuracion.getRespuestaMaximoBytes()) {
                            throw new IOException("Respuesta demasiado grande.");
                        }
                        Trama.escribir(new DataOutputStream(conexion.getOutputStream()), cifrado);
                        registrar(conexion, mensaje.getOperacion() + " -> "
                                + resultado.getEstado() + " (" + cifrado.length + " bytes)");
                    } finally {
                        Arrays.fill(respuesta, (byte) 0);
                    }
                }
            }
        } catch (IOException | GeneralSecurityException | SecurityException ex) {
            System.err.println("[SERVIDOR] " + LocalTime.now().withNano(0) + " "
                    + socket.getInetAddress().getHostAddress()
                    + " - Conexion rechazada o interrumpida.");
        }
    }

    private static void registrar(Socket conexion, String detalle) {
        System.out.println("[SERVIDOR] " + LocalTime.now().withNano(0) + " "
                + conexion.getInetAddress().getHostAddress() + " - " + detalle);
    }
}
