package securevault.servidor.seguridad;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class HashContrasena {

    private static final int ITERACIONES = 600000;
    private static final SecureRandom AZAR = new SecureRandom();

    private HashContrasena() {
    }

    public static byte[] nuevaSal() {
        byte[] sal = new byte[16];
        AZAR.nextBytes(sal);
        return sal;
    }

    public static byte[] derivar(char[] secreto, byte[] sal) {
        PBEKeySpec especificacion = new PBEKeySpec(secreto, sal, ITERACIONES, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(especificacion).getEncoded();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("No se pudo proteger el secreto.", ex);
        } finally {
            especificacion.clearPassword();
        }
    }

    public static boolean verificar(char[] secreto, String hashHex, String salHex) {
        byte[] sal = null;
        byte[] esperado = null;
        byte[] calculado = null;
        boolean formatoValido = false;
        try {
            if (hashHex != null && hashHex.length() == 64 && salHex != null && salHex.length() == 32) {
                sal = deHex(salHex);
                esperado = deHex(hashHex);
                formatoValido = true;
            }
        } catch (IllegalArgumentException ex) {
            formatoValido = false;
        }
        if (!formatoValido) {
            sal = new byte[16];
            esperado = new byte[32];
        }
        try {
            calculado = derivar(secreto, sal);
            return MessageDigest.isEqual(esperado, calculado) && formatoValido;
        } finally {
            Arrays.fill(sal, (byte) 0);
            Arrays.fill(esperado, (byte) 0);
            if (calculado != null) { Arrays.fill(calculado, (byte) 0); }
        }
    }

    public static String aHex(byte[] datos) {
        char[] texto = new char[datos.length * 2];
        char[] digitos = "0123456789abcdef".toCharArray();
        for (int i = 0; i < datos.length; i++) {
            texto[i * 2] = digitos[(datos[i] & 255) >>> 4];
            texto[i * 2 + 1] = digitos[datos[i] & 15];
        }
        return new String(texto);
    }

    public static byte[] deHex(String texto) {
        if (texto.length() % 2 != 0) { throw new IllegalArgumentException("Hexadecimal invalido."); }
        byte[] datos = new byte[texto.length() / 2];
        for (int i = 0; i < datos.length; i++) {
            int alto = Character.digit(texto.charAt(i * 2), 16);
            int bajo = Character.digit(texto.charAt(i * 2 + 1), 16);
            if (alto < 0 || bajo < 0) { throw new IllegalArgumentException("Hexadecimal invalido."); }
            datos[i] = (byte) (alto * 16 + bajo);
        }
        return datos;
    }
}
