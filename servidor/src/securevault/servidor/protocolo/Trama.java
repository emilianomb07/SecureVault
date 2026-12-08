package securevault.servidor.protocolo;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

public final class Trama {

    private Trama() {
    }

    public static void escribir(DataOutputStream salida, byte[] contenido) throws IOException {
        salida.writeInt(contenido.length);
        salida.write(contenido);
        salida.flush();
    }

    public static byte[] leer(DataInputStream entrada, int maximo) throws IOException {
        int longitud = entrada.readInt();
        if (longitud < 0 || longitud > maximo) {
            throw new TramaDemasiadoGrandeException(
                    "Longitud de trama no permitida: " + longitud + " bytes (maximo " + maximo + ")");
        }
        byte[] contenido = new byte[longitud];
        entrada.readFully(contenido);
        return contenido;
    }
}
