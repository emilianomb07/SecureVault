package securevault.proxy;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import securevault.proxy.configuracion.Configuracion;
import securevault.proxy.protocolo.Trama;

public class ClienteFalso {

    private static final String HOST_PROXY = "127.0.0.1";
    private static final int MAXIMO_RESPUESTA_BYTES = 16777216;
    private static int fallas = 0;

    public static void main(String[] args) throws Exception {
        int puerto = Configuracion.cargar().getPuerto();

        String normal = enviarTrama(puerto, "paquete de prueba".getBytes(StandardCharsets.UTF_8));
        verificar("Trama normal llega al servidor y regresa la respuesta (" + normal + ")",
                normal.startsWith("CIFRADA|"));

        Thread.sleep(1100);
        String grande = enviarSoloLongitud(puerto, 20 * 1024 * 1024);
        verificar("Trama de 20 MB se rechaza con 413 (" + grande + ")",
                grande.startsWith("PROXY|413"));

        Thread.sleep(1100);
        int aceptadas = 0;
        int rechazadas = 0;
        for (int i = 0; i < 10; i++) {
            String respuesta = enviarTrama(puerto, ("rafaga " + i).getBytes(StandardCharsets.UTF_8));
            if (respuesta.startsWith("PROXY|429")) {
                rechazadas++;
            } else if (respuesta.startsWith("CIFRADA|")) {
                aceptadas++;
            }
        }
        verificar("Rafaga de 10: " + aceptadas + " aceptadas y " + rechazadas + " rechazadas con 429",
                rechazadas > 0 && aceptadas > 0 && aceptadas + rechazadas == 10);

        System.out.println(fallas == 0 ? "TODAS LAS PRUEBAS PASARON" : fallas + " PRUEBA(S) FALLARON");
    }

    private static String enviarTrama(int puerto, byte[] contenido) {
        try (Socket socket = new Socket(HOST_PROXY, puerto)) {
            DataOutputStream salida = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            Trama.escribir(salida, contenido);
            return leerRespuesta(socket);
        } catch (IOException ex) {
            return "ERROR: " + ex.getMessage();
        }
    }

    private static String enviarSoloLongitud(int puerto, int longitudDeclarada) {
        try (Socket socket = new Socket(HOST_PROXY, puerto)) {
            DataOutputStream salida = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            salida.writeInt(longitudDeclarada);
            salida.flush();
            return leerRespuesta(socket);
        } catch (IOException ex) {
            return "ERROR: " + ex.getMessage();
        }
    }

    private static String leerRespuesta(Socket socket) throws IOException {
        socket.setSoTimeout(35000);
        DataInputStream entrada = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
        return new String(Trama.leer(entrada, MAXIMO_RESPUESTA_BYTES), StandardCharsets.UTF_8);
    }

    private static void verificar(String descripcion, boolean resultado) {
        System.out.println((resultado ? "[PASA] " : "[FALLA] ") + descripcion);
        if (!resultado) {
            fallas++;
        }
    }
}
