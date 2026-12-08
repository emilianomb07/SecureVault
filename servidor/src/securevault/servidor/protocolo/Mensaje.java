package securevault.servidor.protocolo;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.Arrays;

public final class Mensaje implements AutoCloseable {

    private final UUID id;
    private final String operacion;
    private final int estado;
    private final byte[] datos;

    private Mensaje(UUID id, String operacion, int estado, byte[] datos) {
        if (id == null || operacion == null || operacion.isEmpty()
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

    public byte[] codificar() throws IOException {
        byte[] nombre = operacion.getBytes(StandardCharsets.UTF_8);
        ByteBuffer buffer = ByteBuffer.allocate(32 + nombre.length + datos.length);
        buffer.putInt(1).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits());
        buffer.putInt(nombre.length).put(nombre).putInt(estado).putInt(datos.length).put(datos);
        return buffer.array();
    }

    public static Mensaje decodificar(byte[] contenido, int maximo) throws IOException {
        if (contenido.length > maximo) {
            throw new IOException("Mensaje demasiado grande.");
        }
        try (DataInputStream entrada = new DataInputStream(new ByteArrayInputStream(contenido))) {
            if (entrada.readInt() != 1) {
                throw new IOException("Version de mensaje no soportada.");
            }
            UUID id = new UUID(entrada.readLong(), entrada.readLong());
            byte[] nombre = leerCampo(entrada, 128);
            String operacion = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(nombre)).toString();
            int estado = entrada.readInt();
            byte[] datos = leerCampo(entrada, maximo);
            try {
                if (entrada.available() != 0) {
                    throw new IOException("Datos adicionales en el mensaje.");
                }
                return new Mensaje(id, operacion, estado, datos);
            } finally {
                Arrays.fill(datos, (byte) 0);
            }
        } catch (CharacterCodingException | IllegalArgumentException ex) {
            throw new IOException("Mensaje invalido.", ex);
        }
    }

    static byte[] leerCampo(DataInputStream entrada, int maximo) throws IOException {
        int longitud = entrada.readInt();
        if (longitud < 0 || longitud > maximo || longitud > entrada.available()) {
            throw new IOException("Longitud interna invalida.");
        }
        byte[] valor = new byte[longitud];
        entrada.readFully(valor);
        return valor;
    }

    @Override
    public void close() { Arrays.fill(datos, (byte) 0); }
}
