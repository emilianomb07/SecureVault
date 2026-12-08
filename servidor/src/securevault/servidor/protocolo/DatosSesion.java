package securevault.servidor.protocolo;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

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
        byte[] refBytes = referencia.getBytes(StandardCharsets.UTF_8);
        byte[] refBase64 = Base64.getEncoder().encode(refBytes);
        byte[] secretoUtf8 = codificarCaracteres(secreto);
        byte[] secretoBase64 = null;
        try {
            secretoBase64 = Base64.getEncoder().encode(secretoUtf8);
            byte[] salida = new byte[refBase64.length + 1 + secretoBase64.length];
            System.arraycopy(refBase64, 0, salida, 0, refBase64.length);
            salida[refBase64.length] = '|';
            System.arraycopy(secretoBase64, 0, salida, refBase64.length + 1, secretoBase64.length);
            return salida;
        } finally {
            Arrays.fill(secretoUtf8, (byte) 0);
            if (secretoBase64 != null) {
                Arrays.fill(secretoBase64, (byte) 0);
            }
        }
    }

    public static DatosSesion leer(byte[] contenido, boolean mfa) throws IOException {
        if (contenido == null || contenido.length == 0) {
            throw new IOException("Datos de sesion invalidos.");
        }
        int[] pipes = Mensaje.buscarSeparadores(contenido, 1);
        byte[] refBase64 = Arrays.copyOfRange(contenido, 0, pipes[0]);
        byte[] secretoBase64 = Arrays.copyOfRange(contenido, pipes[0] + 1, contenido.length);
        byte[] secretoUtf8 = null;
        char[] secreto = null;
        try {
            byte[] refBytes = Base64.getDecoder().decode(refBase64);
            if (refBytes.length == 0 || refBytes.length > (mfa ? 4096 : 200)) {
                throw new IOException("Referencia invalida.");
            }
            String referencia = Mensaje.textoEstricto(refBytes, 0, refBytes.length);
            if (referencia.isEmpty() || (!mfa && referencia.length() > 50)) {
                throw new IOException("Referencia invalida.");
            }
            secretoUtf8 = Base64.getDecoder().decode(secretoBase64);
            secreto = decodificarCaracteres(secretoUtf8);
            if (secreto.length < 1 || secreto.length > (mfa ? 6 : 1024)) {
                throw new IOException("Longitud de secreto invalida.");
            }
            if (mfa && !esCodigo(secreto)) {
                throw new IOException("Codigo invalido.");
            }
            return new DatosSesion(referencia, secreto);
        } catch (IllegalArgumentException ex) {
            if (secreto != null) { Arrays.fill(secreto, '\0'); }
            throw new IOException("Datos de sesion invalidos.", ex);
        } catch (IOException | RuntimeException ex) {
            if (secreto != null) { Arrays.fill(secreto, '\0'); }
            throw ex;
        } finally {
            Arrays.fill(secretoBase64, (byte) 0);
            if (secretoUtf8 != null) {
                Arrays.fill(secretoUtf8, (byte) 0);
            }
        }
    }

    private static byte[] codificarCaracteres(char[] caracteres) {
        try {
            ByteBuffer buffer = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(caracteres));
            byte[] resultado = new byte[buffer.remaining()];
            buffer.get(resultado);
            if (buffer.hasArray()) {
                Arrays.fill(buffer.array(), (byte) 0);
            }
            return resultado;
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Caracteres invalidos en el secreto.", ex);
        }
    }

    private static char[] decodificarCaracteres(byte[] bytes) throws IOException {
        try {
            CharBuffer buffer = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes));
            char[] resultado = new char[buffer.remaining()];
            buffer.get(resultado);
            if (buffer.hasArray()) {
                Arrays.fill(buffer.array(), '\0');
            }
            return resultado;
        } catch (CharacterCodingException ex) {
            throw new IOException("Secreto UTF-8 invalido.", ex);
        }
    }

    private static boolean esCodigo(char[] codigo) {
        if (codigo == null || codigo.length != 6) { return false; }
        for (char digito : codigo) { if (digito < '0' || digito > '9') { return false; } }
        return true;
    }

    public static byte[] codificarAcceso(String token, int usuario, String username, String rol, long expiracion) {
        if (token == null || token.isEmpty() || usuario <= 0 || username == null || username.isEmpty()
                || rol == null || rol.isEmpty() || expiracion <= 0) {
            throw new IllegalArgumentException("Datos de acceso invalidos.");
        }
        String cadena = Base64.getEncoder().encodeToString(token.getBytes(StandardCharsets.UTF_8))
                + "|" + Base64.getEncoder().encodeToString(Integer.toString(usuario).getBytes(StandardCharsets.UTF_8))
                + "|" + Base64.getEncoder().encodeToString(username.getBytes(StandardCharsets.UTF_8))
                + "|" + Base64.getEncoder().encodeToString(rol.getBytes(StandardCharsets.UTF_8))
                + "|" + Base64.getEncoder().encodeToString(Long.toString(expiracion).getBytes(StandardCharsets.UTF_8));
        return cadena.getBytes(StandardCharsets.UTF_8);
    }

    public static Acceso leerAcceso(byte[] contenido) throws IOException {
        if (contenido == null || contenido.length == 0) {
            throw new IOException("Datos de acceso invalidos.");
        }
        int[] pipes = Mensaje.buscarSeparadores(contenido, 4);
        try {
            String token = decodificarCampo(contenido, 0, pipes[0], 4096);
            int usuario = Integer.parseInt(decodificarCampo(contenido, pipes[0] + 1, pipes[1], 16));
            String username = decodificarCampo(contenido, pipes[1] + 1, pipes[2], 200);
            String rol = decodificarCampo(contenido, pipes[2] + 1, pipes[3], 32);
            long expiracion = Long.parseLong(decodificarCampo(contenido, pipes[3] + 1, contenido.length, 32));
            if (token.isEmpty() || usuario <= 0 || username.isEmpty() || username.length() > 50
                    || !("OPERADOR".equals(rol) || "AUTORIZADOR".equals(rol) || "AUDITOR".equals(rol))
                    || expiracion <= 0) {
                throw new IOException("Datos de acceso invalidos.");
            }
            return new Acceso(token, usuario, username, rol, expiracion);
        } catch (IllegalArgumentException ex) {
            throw new IOException("Datos de acceso invalidos.", ex);
        }
    }

    private static String decodificarCampo(byte[] contenido, int inicio, int fin, int maximo) throws IOException {
        byte[] base64 = Arrays.copyOfRange(contenido, inicio, fin);
        byte[] bytes = Base64.getDecoder().decode(base64);
        if (bytes.length > maximo) {
            throw new IOException("Campo de acceso demasiado grande.");
        }
        return Mensaje.textoEstricto(bytes, 0, bytes.length);
    }

    public static final class Acceso {
        public final String token;
        public final int usuario;
        public final String username;
        public final String rol;
        public final long expiracion;

        private Acceso(String token, int usuario, String username, String rol, long expiracion) {
            this.token = token;
            this.usuario = usuario;
            this.username = username;
            this.rol = rol;
            this.expiracion = expiracion;
        }
    }

    @Override
    public void close() { Arrays.fill(secreto, '\0'); }
}
