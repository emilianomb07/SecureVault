package securevault.servidor.protocolo;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

public final class Mensaje implements AutoCloseable {

    private static final String VERSION = "1";
    private static final String SEPARADOR = "|";

    private final UUID id;
    private final String operacion;
    private final int estado;
    private final byte[] datos;

    private Mensaje(UUID id, String operacion, int estado, byte[] datos) {
        if (id == null || operacion == null || operacion.isEmpty()
                || operacion.contains(SEPARADOR)
                || operacion.getBytes(StandardCharsets.UTF_8).length > 128
                || estado < 0 || estado > 599 || datos == null) {
            throw new IllegalArgumentException("Mensaje invalido.");
        }
        this.id = id;
        this.operacion = operacion;
        this.estado = estado;
        this.datos = datos.clone();
    }

    public static Mensaje solicitud(String operacion, byte[] datos) {
        return new Mensaje(UUID.randomUUID(), operacion, 0, datos);
    }

    public Mensaje responder(int estado, byte[] datos) {
        if (estado < 100) {
            throw new IllegalArgumentException("Estado de respuesta invalido.");
        }
        return new Mensaje(id, operacion, estado, datos);
    }

    public UUID getId() { return id; }
    public String getOperacion() { return operacion; }
    public int getEstado() { return estado; }
    public byte[] getDatos() { return datos.clone(); }

    public byte[] codificar() {
        byte[] encabezado = (VERSION + SEPARADOR + id + SEPARADOR + operacion
                + SEPARADOR + estado + SEPARADOR).getBytes(StandardCharsets.UTF_8);
        byte[] datosBase64 = Base64.getEncoder().encode(datos);
        byte[] salida = new byte[encabezado.length + datosBase64.length];
        try {
            System.arraycopy(encabezado, 0, salida, 0, encabezado.length);
            System.arraycopy(datosBase64, 0, salida, encabezado.length, datosBase64.length);
            return salida;
        } finally {
            Arrays.fill(datosBase64, (byte) 0);
        }
    }

    public static Mensaje decodificar(byte[] contenido, int maximo) throws IOException {
        if (contenido == null || contenido.length > maximo) {
            throw new IOException("Mensaje demasiado grande.");
        }
        int[] pipes = buscarSeparadores(contenido, 4);
        String version = textoEstricto(contenido, 0, pipes[0]);
        if (!VERSION.equals(version)) {
            throw new IOException("Version de mensaje no soportada.");
        }
        String idTexto = textoEstricto(contenido, pipes[0] + 1, pipes[1]);
        String operacion = textoEstricto(contenido, pipes[1] + 1, pipes[2]);
        String estadoTexto = textoEstricto(contenido, pipes[2] + 1, pipes[3]);

        byte[] datosBase64 = Arrays.copyOfRange(contenido, pipes[3] + 1, contenido.length);
        byte[] datos = null;
        try {
            UUID id = UUID.fromString(idTexto);
            int estado = Integer.parseInt(estadoTexto);
            datos = Base64.getDecoder().decode(datosBase64);
            if (datos.length > maximo) {
                throw new IOException("Datos del mensaje demasiado grandes.");
            }
            return new Mensaje(id, operacion, estado, datos);
        } catch (IllegalArgumentException ex) {
            throw new IOException("Mensaje invalido.", ex);
        } finally {
            Arrays.fill(datosBase64, (byte) 0);
            if (datos != null) {
                Arrays.fill(datos, (byte) 0);
            }
        }
    }

    static int[] buscarSeparadores(byte[] contenido, int esperados) throws IOException {
        int[] posiciones = new int[esperados];
        int encontrados = 0;
        for (int i = 0; i < contenido.length; i++) {
            if (contenido[i] == '|') {
                if (encontrados == esperados) {
                    throw new IOException("Formato de mensaje con separadores adicionales.");
                }
                posiciones[encontrados++] = i;
            }
        }
        if (encontrados != esperados) {
            throw new IOException("Formato de mensaje incompleto.");
        }
        return posiciones;
    }

    static String textoEstricto(byte[] contenido, int inicio, int fin) throws IOException {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .decode(ByteBuffer.wrap(contenido, inicio, fin - inicio))
                    .toString();
        } catch (CharacterCodingException ex) {
            throw new IOException("Texto UTF-8 invalido.", ex);
        }
    }

    @Override
    public void close() { Arrays.fill(datos, (byte) 0); }
}
