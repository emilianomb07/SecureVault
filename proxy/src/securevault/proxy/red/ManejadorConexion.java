package securevault.proxy.red;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.LocalTime;
import java.util.Arrays;
import securevault.proxy.configuracion.Configuracion;
import securevault.proxy.protocolo.SobreHmac;
import securevault.proxy.protocolo.Trama;
import securevault.proxy.protocolo.TramaDemasiadoGrandeException;
import securevault.proxy.seguridad.LimitadorPeticiones;

public final class ManejadorConexion implements Runnable {

    private static final String RESPUESTA_429 = "429 DEMASIADAS PETICIONES";
    private static final String RESPUESTA_413 = "413 TRAMA DEMASIADO GRANDE";
    private static final String RESPUESTA_500 = "500 ERROR INTERNO";
    private static final int TIEMPO_DESCARTE_MS = 500;
    private static final int MAXIMO_BYTES_DESCARTE = 1024 * 1024;

    private final Socket cliente;
    private final Configuracion configuracion;
    private final LimitadorPeticiones limitador;
    private final String ipCliente;

    public ManejadorConexion(Socket cliente, Configuracion configuracion, LimitadorPeticiones limitador) {
        this.cliente = cliente;
        this.configuracion = configuracion;
        this.limitador = limitador;
        this.ipCliente = cliente.getInetAddress().getHostAddress();
    }

    @Override
    public void run() {
        try (Socket socket = cliente) {
            DataOutputStream salidaCliente = new DataOutputStream(
                    new BufferedOutputStream(socket.getOutputStream()));

            if (!limitador.permitir(ipCliente)) {
                responderProxy(socket, salidaCliente, RESPUESTA_429);
                registrar("Rechazada por rate limit (429)");
                return;
            }

            socket.setSoTimeout(configuracion.getTiempoEsperaClienteMs());
            DataInputStream entradaCliente = new DataInputStream(
                    new BufferedInputStream(socket.getInputStream()));

            byte[] paquete;
            try {
                paquete = Trama.leer(entradaCliente, configuracion.getTramaMaximoBytes());
            } catch (TramaDemasiadoGrandeException ex) {
                responderProxy(socket, salidaCliente, RESPUESTA_413);
                registrar("Rechazada por tamano (413): " + ex.getMessage());
                return;
            }

            byte[] psk = configuracion.getPsk();
            byte[] sobre;
            try {
                sobre = SobreHmac.armar(configuracion.getAccessKeyId(), paquete, psk);
            } finally {
                Arrays.fill(psk, (byte) 0);
            }
            byte[] respuesta = reenviarAlServidor(sobre);
            if (respuesta == null) {
                responderProxy(socket, salidaCliente, RESPUESTA_500);
                return;
            }

            Trama.escribir(salidaCliente, respuesta);
            registrar("Reenviada: " + paquete.length + " bytes, respuesta de "
                    + respuesta.length + " bytes");
        } catch (SocketTimeoutException ex) {
            registrar("El cliente no envio su trama a tiempo");
        } catch (IOException ex) {
            registrar("Conexion con el cliente terminada: " + ex.getMessage());
        }
    }

    private byte[] reenviarAlServidor(byte[] sobre) {
        int tiempoEspera = configuracion.getTiempoEsperaServidorMs();
        try (Socket servidor = new Socket()) {
            servidor.connect(new InetSocketAddress(
                    configuracion.getServidorIp(), configuracion.getServidorPuerto()), tiempoEspera);
            servidor.setSoTimeout(tiempoEspera);
            DataOutputStream salidaServidor = new DataOutputStream(
                    new BufferedOutputStream(servidor.getOutputStream()));
            DataInputStream entradaServidor = new DataInputStream(
                    new BufferedInputStream(servidor.getInputStream()));
            Trama.escribir(salidaServidor, sobre);
            return Trama.leer(entradaServidor, configuracion.getTramaMaximoBytes());
        } catch (EOFException ex) {
            registrar("El servidor cerro la conexion sin responder (500)");
            return null;
        } catch (IOException ex) {
            registrar("Sin respuesta valida del servidor (500): " + ex.getMessage());
            return null;
        }
    }

    private void responderProxy(Socket socket, DataOutputStream salida, String codigoTexto)
            throws IOException {
        Trama.escribir(salida, ("PROXY|" + codigoTexto).getBytes(StandardCharsets.UTF_8));
        socket.shutdownOutput();
        descartarEntradaPendiente(socket);
    }

    private void descartarEntradaPendiente(Socket socket) {
        try {
            socket.setSoTimeout(TIEMPO_DESCARTE_MS);
            InputStream entrada = socket.getInputStream();
            byte[] buffer = new byte[8192];
            int descartados = 0;
            int leidos;
            while (descartados < MAXIMO_BYTES_DESCARTE && (leidos = entrada.read(buffer)) != -1) {
                descartados += leidos;
            }
        } catch (IOException ex) {
            return;
        }
    }

    private void registrar(String mensaje) {
        System.out.println("[PROXY] " + LocalTime.now().withNano(0) + " " + ipCliente + " - " + mensaje);
    }
}
