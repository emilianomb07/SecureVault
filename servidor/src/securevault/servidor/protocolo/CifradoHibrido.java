package securevault.servidor.protocolo;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

public final class CifradoHibrido {

    private static final SecureRandom AZAR = new SecureRandom();
    private static final int SOLICITUD = 0x53560101;
    private static final int RESPUESTA = 0x53560102;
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
            throws GeneralSecurityException, IOException {
        return cifrar(datos, llave, rsa(Cipher.ENCRYPT_MODE, publica, llave), SOLICITUD);
    }

    public static Solicitud abrirSolicitud(byte[] paquete, PrivateKey privada, int maximo)
            throws GeneralSecurityException, IOException {
        try (DataInputStream entrada = entrada(paquete, maximo, SOLICITUD)) {
            byte[] protegida = Mensaje.leerCampo(entrada, 512);
            byte[] llave = rsa(Cipher.DECRYPT_MODE, privada, protegida);
            try {
                return new Solicitud(llave, descifrar(entrada, llave, SOLICITUD, maximo));
            } catch (GeneralSecurityException | IOException | RuntimeException ex) {
                Arrays.fill(llave, (byte) 0);
                throw ex;
            }
        }
    }

    public static byte[] cifrarRespuesta(byte[] datos, byte[] llave)
            throws GeneralSecurityException, IOException {
        return cifrar(datos, llave, null, RESPUESTA);
    }

    public static byte[] abrirRespuesta(byte[] paquete, byte[] llave, int maximo)
            throws GeneralSecurityException, IOException {
        try (DataInputStream entrada = entrada(paquete, maximo, RESPUESTA)) {
            return descifrar(entrada, llave, RESPUESTA, maximo);
        }
    }

    private static byte[] cifrar(byte[] datos, byte[] llave, byte[] protegida, int tipo)
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[12];
        AZAR.nextBytes(iv);
        Cipher aes = aes(Cipher.ENCRYPT_MODE, llave, iv, tipo);
        byte[] cifrado = aes.doFinal(datos);
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream salida = new DataOutputStream(buffer)) {
            salida.writeInt(tipo);
            if (protegida != null) {
                Trama.escribir(salida, protegida);
            }
            salida.write(iv);
            Trama.escribir(salida, cifrado);
        }
        return buffer.toByteArray();
    }

    private static DataInputStream entrada(byte[] paquete, int maximo, int tipo) throws IOException {
        if (paquete.length > maximo) {
            throw new IOException("Paquete demasiado grande.");
        }
        DataInputStream entrada = new DataInputStream(new ByteArrayInputStream(paquete));
        if (entrada.readInt() != tipo) {
            throw new IOException("Version o direccion de paquete incorrecta.");
        }
        return entrada;
    }

    private static byte[] descifrar(DataInputStream entrada, byte[] llave, int tipo, int maximo)
            throws GeneralSecurityException, IOException {
        byte[] iv = new byte[12];
        entrada.readFully(iv);
        byte[] cifrado = Mensaje.leerCampo(entrada, maximo);
        if (cifrado.length < 16 || entrada.available() != 0) {
            throw new IOException("Paquete cifrado invalido.");
        }
        return aes(Cipher.DECRYPT_MODE, llave, iv, tipo).doFinal(cifrado);
    }

    private static Cipher aes(int modo, byte[] llave, byte[] iv, int tipo)
            throws GeneralSecurityException {
        if (llave.length != 16) {
            throw new GeneralSecurityException("Longitud de llave AES invalida.");
        }
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        aes.init(modo, new SecretKeySpec(llave, "AES"), new GCMParameterSpec(128, iv));
        aes.updateAAD(new byte[] {(byte) (tipo >>> 24), (byte) (tipo >>> 16),
            (byte) (tipo >>> 8), (byte) tipo});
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
