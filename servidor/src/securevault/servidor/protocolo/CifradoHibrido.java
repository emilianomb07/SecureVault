package securevault.servidor.protocolo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

public final class CifradoHibrido {

    private static final SecureRandom AZAR = new SecureRandom();
    private static final String PREFIJO_SOLICITUD = "SOLICITUD";
    private static final String PREFIJO_RESPUESTA = "CIFRADA";
    private static final String SEPARADOR = "|";
    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private CifradoHibrido() {
    }

    public static byte[] generarLlave() {
        byte[] llave = new byte[16];
        AZAR.nextBytes(llave);
        return llave;
    }

    public static byte[] cifrarSolicitud(byte[] datos, byte[] llave, PublicKey publica)
            throws GeneralSecurityException {
        byte[] protegida = rsa(Cipher.ENCRYPT_MODE, publica, llave);
        byte[] iv = generarIv();
        byte[] cifrado = aes(Cipher.ENCRYPT_MODE, llave, iv, PREFIJO_SOLICITUD).doFinal(datos);
        String paquete = PREFIJO_SOLICITUD
                + SEPARADOR + Base64.getEncoder().encodeToString(protegida)
                + SEPARADOR + Base64.getEncoder().encodeToString(iv)
                + SEPARADOR + Base64.getEncoder().encodeToString(cifrado);
        return paquete.getBytes(StandardCharsets.UTF_8);
    }

    public static Solicitud abrirSolicitud(byte[] paquete, PrivateKey privada, int maximo)
            throws GeneralSecurityException, IOException {
        if (paquete == null || paquete.length > maximo) {
            throw new IOException("Paquete demasiado grande.");
        }
        String[] partes = separar(paquete, 4, PREFIJO_SOLICITUD);
        byte[] protegida = decodificar(partes[1], 512);
        byte[] iv = decodificar(partes[2], 12);
        byte[] cifrado = decodificar(partes[3], maximo);
        byte[] llave = rsa(Cipher.DECRYPT_MODE, privada, protegida);
        try {
            return new Solicitud(llave, descifrar(cifrado, llave, iv, PREFIJO_SOLICITUD));
        } catch (GeneralSecurityException | IOException | RuntimeException ex) {
            Arrays.fill(llave, (byte) 0);
            throw ex;
        }
    }

    public static byte[] cifrarRespuesta(byte[] datos, byte[] llave)
            throws GeneralSecurityException {
        byte[] iv = generarIv();
        byte[] cifrado = aes(Cipher.ENCRYPT_MODE, llave, iv, PREFIJO_RESPUESTA).doFinal(datos);
        String paquete = PREFIJO_RESPUESTA
                + SEPARADOR + Base64.getEncoder().encodeToString(iv)
                + SEPARADOR + Base64.getEncoder().encodeToString(cifrado);
        return paquete.getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] abrirRespuesta(byte[] paquete, byte[] llave, int maximo)
            throws GeneralSecurityException, IOException {
        if (paquete == null || paquete.length > maximo) {
            throw new IOException("Paquete demasiado grande.");
        }
        String[] partes = separar(paquete, 3, PREFIJO_RESPUESTA);
        byte[] iv = decodificar(partes[1], 12);
        byte[] cifrado = decodificar(partes[2], maximo);
        return descifrar(cifrado, llave, iv, PREFIJO_RESPUESTA);
    }

    private static byte[] generarIv() {
        byte[] iv = new byte[12];
        AZAR.nextBytes(iv);
        return iv;
    }

    private static String[] separar(byte[] paquete, int partesEsperadas, String prefijo)
            throws IOException {
        String texto = Mensaje.textoEstricto(paquete, 0, paquete.length);
        String[] partes = texto.split("\\|", -1);
        if (partes.length != partesEsperadas || !prefijo.equals(partes[0])) {
            throw new IOException("Version o direccion de paquete incorrecta.");
        }
        return partes;
    }

    private static byte[] decodificar(String base64, int maximo) throws IOException {
        try {
            byte[] bytes = Base64.getDecoder().decode(base64);
            if (bytes.length > maximo) {
                throw new IOException("Campo cifrado demasiado grande.");
            }
            return bytes;
        } catch (IllegalArgumentException ex) {
            throw new IOException("Base64 invalido en paquete cifrado.", ex);
        }
    }

    private static byte[] descifrar(byte[] cifrado, byte[] llave, byte[] iv, String tipo)
            throws GeneralSecurityException, IOException {
        if (iv.length != 12 || cifrado.length < 16) {
            throw new IOException("Paquete cifrado invalido.");
        }
        return aes(Cipher.DECRYPT_MODE, llave, iv, tipo).doFinal(cifrado);
    }

    private static Cipher aes(int modo, byte[] llave, byte[] iv, String tipo)
            throws GeneralSecurityException {
        if (llave.length != 16) {
            throw new GeneralSecurityException("Longitud de llave AES invalida.");
        }
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(modo, new SecretKeySpec(llave, "AES"), new GCMParameterSpec(128, iv));
        aes.updateAAD(tipo.getBytes(StandardCharsets.UTF_8));
        return aes;
    }

    private static byte[] rsa(int modo, Key llave, byte[] datos) throws GeneralSecurityException {
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        rsa.init(modo, llave, OAEP);
        return rsa.doFinal(datos);
    }

    public static final class Solicitud implements AutoCloseable {

        private final byte[] llave;
        private final byte[] contenido;
        private boolean cerrada;

        private Solicitud(byte[] llave, byte[] contenido) {
            this.llave = llave;
            this.contenido = contenido;
        }

        public byte[] getContenido() {
            comprobarAbierta();
            return contenido;
        }

        public byte[] responder(byte[] datos) throws GeneralSecurityException, IOException {
            comprobarAbierta();
            return cifrarRespuesta(datos, llave);
        }

        private void comprobarAbierta() {
            if (cerrada) {
                throw new IllegalStateException("El intercambio ya termino.");
            }
        }

        @Override
        public void close() {
            cerrada = true;
            Arrays.fill(llave, (byte) 0);
            Arrays.fill(contenido, (byte) 0);
        }
    }
}
