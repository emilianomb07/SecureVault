package securevault.servidor.protocolo;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class DatosSesion implements AutoCloseable {

    private final String referencia;
    private final char[] secreto;

    private DatosSesion(String referencia, char[] secreto) {
        this.referencia = referencia;
        this.secreto = secreto;
    }

    public String getReferencia() { return referencia; }
    public char[] getSecreto() { return secreto; }

    public static byte[] codificarInicio(String usuario, char[] contrasena) {
        if (usuario == null || usuario.isEmpty() || usuario.length() > 50
                || contrasena == null || contrasena.length == 0 || contrasena.length > 1024) {
            throw new IllegalArgumentException("Credenciales incompletas o demasiado largas.");
        }
        return codificar(usuario, contrasena);
    }

    public static byte[] codificarMfa(String desafio, char[] codigo) {
        if (desafio == null || desafio.isEmpty() || desafio.length() > 4096 || !esCodigo(codigo)) {
            throw new IllegalArgumentException("Datos de verificacion invalidos.");
        }
        return codificar(desafio, codigo);
    }

    private static byte[] codificar(String referencia, char[] secreto) {
        byte[] texto = referencia.getBytes(StandardCharsets.UTF_8);
        ByteBuffer buffer = ByteBuffer.allocate(8 + texto.length + secreto.length * 2);
        buffer.putInt(texto.length).put(texto).putInt(secreto.length);
        for (char caracter : secreto) { buffer.putChar(caracter); }
        return buffer.array();
    }

    public static DatosSesion leer(byte[] contenido, boolean mfa) throws IOException {
        char[] secreto = null;
        try (DataInputStream entrada = new DataInputStream(new ByteArrayInputStream(contenido))) {
            byte[] texto = Mensaje.leerCampo(entrada, mfa ? 4096 : 200);
            String referencia = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(texto)).toString();
            int longitud = entrada.readInt();
            if (referencia.isEmpty() || (!mfa && referencia.length() > 50)
                    || longitud < 1 || longitud > (mfa ? 6 : 1024)
                    || entrada.available() != longitud * 2) {
                throw new IOException("Datos de sesion invalidos.");
            }
            secreto = new char[longitud];
            for (int i = 0; i < longitud; i++) { secreto[i] = entrada.readChar(); }
            if (mfa && !esCodigo(secreto)) { throw new IOException("Codigo invalido."); }
            return new DatosSesion(referencia, secreto);
        } catch (IOException | RuntimeException ex) {
            if (secreto != null) { Arrays.fill(secreto, '\0'); }
            throw ex;
        }
    }

    private static boolean esCodigo(char[] codigo) {
        if (codigo == null || codigo.length != 6) { return false; }
        for (char digito : codigo) { if (digito < '0' || digito > '9') { return false; } }
        return true;
    }

    @Override
    public void close() { Arrays.fill(secreto, '\0'); }
}
