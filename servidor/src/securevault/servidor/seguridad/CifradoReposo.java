package securevault.servidor.seguridad;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class CifradoReposo implements AutoCloseable {

    private static final String TRANSFORMACION = "AES/GCM/NoPadding";
    private static final int BYTES_LLAVE = 16;
    private static final int BYTES_IV = 12;
    private static final int BITS_TAG = 128;
    private static final String SEPARADOR = "|";
    private static final SecureRandom AZAR = new SecureRandom();

    private final byte[] llave;
    private boolean cerrado;

    public CifradoReposo(byte[] llave) {
        if (llave == null || llave.length != BYTES_LLAVE) {
            throw new IllegalArgumentException("La llave AES en reposo debe medir 16 bytes (128 bits).");
        }
        this.llave = llave.clone();
    }

    public String cifrar(String textoPlano) {
        comprobarAbierto();
        if (textoPlano == null) {
            throw new IllegalArgumentException("El texto a cifrar no puede ser nulo.");
        }
        byte[] iv = new byte[BYTES_IV];
        AZAR.nextBytes(iv);
        try {
            Cipher aes = Cipher.getInstance(TRANSFORMACION);
            aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(llave, "AES"), new GCMParameterSpec(BITS_TAG, iv));
            byte[] cifrado = aes.doFinal(textoPlano.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(iv)
                    + SEPARADOR + Base64.getEncoder().encodeToString(cifrado);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("No se pudo cifrar el dato en reposo.", ex);
        }
    }

    public String descifrar(String almacenado) {
        comprobarAbierto();
        if (almacenado == null || almacenado.isEmpty()) {
            throw new SecurityException("Dato cifrado en reposo ausente.");
        }
        String[] partes = almacenado.split("\\|", -1);
        if (partes.length != 2) {
            throw new SecurityException("Formato de dato cifrado en reposo invalido.");
        }
        byte[] iv;
        byte[] cifrado;
        try {
            iv = Base64.getDecoder().decode(partes[0]);
            cifrado = Base64.getDecoder().decode(partes[1]);
        } catch (IllegalArgumentException ex) {
            throw new SecurityException("Base64 invalido en dato cifrado en reposo.", ex);
        }
        if (iv.length != BYTES_IV || cifrado.length < 16) {
            throw new SecurityException("Longitud invalida en dato cifrado en reposo.");
        }
        try {
            Cipher aes = Cipher.getInstance(TRANSFORMACION);
            aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(llave, "AES"), new GCMParameterSpec(BITS_TAG, iv));
            return new String(aes.doFinal(cifrado), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException ex) {
            throw new SecurityException("Fallo la autenticacion del dato cifrado en reposo.", ex);
        }
    }

    private void comprobarAbierto() {
        if (cerrado) {
            throw new IllegalStateException("CifradoReposo ya fue cerrado.");
        }
    }

    @Override
    public void close() {
        cerrado = true;
        Arrays.fill(llave, (byte) 0);
    }
}
