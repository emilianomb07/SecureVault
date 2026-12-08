package securevault.cliente.red;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.Arrays;
import securevault.cliente.configuracion.Configuracion;
import securevault.cliente.protocolo.CifradoHibrido;
import securevault.cliente.protocolo.Llaves;
import securevault.cliente.protocolo.Mensaje;
import securevault.cliente.protocolo.Trama;

public final class ConexionProxy {

    private final Configuracion configuracion;
    private final PublicKey publicaServidor;

    public ConexionProxy(Configuracion configuracion) throws IOException, GeneralSecurityException {
        this.configuracion = configuracion;
        publicaServidor = Llaves.cargarPublica(configuracion.getLlavePublicaServidor());
    }

    public Mensaje enviar(Mensaje solicitud) throws IOException, GeneralSecurityException {
        if (solicitud.getEstado() != 0) {
            throw new IllegalArgumentException("Se esperaba una solicitud.");
        }
        byte[] llave = CifradoHibrido.generarLlave();
        byte[] contenido = solicitud.codificar();
        byte[] claro = null;
        try {
            int maximo = configuracion.getTramaMaximoBytes();
            if (contenido.length > maximo) { throw new ErrorProxyException(413); }
            byte[] paquete = CifradoHibrido.cifrarSolicitud(contenido, llave, publicaServidor);
            if (paquete.length > maximo) {
                throw new ErrorProxyException(413);
            }
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(configuracion.getProxyHost(),
                        configuracion.getProxyPuerto()), configuracion.getTiempoConexionMs());
                socket.setSoTimeout(configuracion.getTiempoRespuestaMs());
                Trama.escribir(new DataOutputStream(socket.getOutputStream()), paquete);
                byte[] respuesta = Trama.leer(new DataInputStream(socket.getInputStream()), maximo);
                comprobarErrorProxy(respuesta);
                claro = CifradoHibrido.abrirRespuesta(respuesta, llave, maximo);
                Mensaje mensaje = Mensaje.decodificar(claro, maximo);
                if (!solicitud.getId().equals(mensaje.getId())
                        || !solicitud.getOperacion().equals(mensaje.getOperacion())
                        || mensaje.getEstado() < 100) {
                    throw new IOException("La respuesta no corresponde a la solicitud.");
                }
                return mensaje;
            }
        } finally {
            Arrays.fill(llave, (byte) 0);
            Arrays.fill(contenido, (byte) 0);
            if (claro != null) {
                Arrays.fill(claro, (byte) 0);
            }
        }
    }

    private static void comprobarErrorProxy(byte[] respuesta) throws IOException {
        byte[] prefijo = "PROXY|".getBytes(StandardCharsets.US_ASCII);
        if (respuesta.length < prefijo.length) {
            return;
        }
        for (int i = 0; i < prefijo.length; i++) {
            if (respuesta[i] != prefijo[i]) {
                return;
            }
        }
        if (respuesta.length > 128) {
            throw new IOException("Respuesta del proxy invalida.");
        }
        String texto = new String(respuesta, StandardCharsets.US_ASCII);
        if (texto.equals("PROXY|429 DEMASIADAS PETICIONES")) {
            throw new ErrorProxyException(429);
        }
        if (texto.equals("PROXY|413 TRAMA DEMASIADO GRANDE")) {
            throw new ErrorProxyException(413);
        }
        if (texto.equals("PROXY|500 ERROR INTERNO")) {
            throw new ErrorProxyException(500);
        }
        throw new IOException("Respuesta del proxy invalida.");
    }
}
