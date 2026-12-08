package securevault.servidor.protocolo;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class SobreHmac {

    private static final String ALGORITMO = "HmacSHA256";
    private static final String SEPARADOR = "|";

    private SobreHmac() {
    }

    public static byte[] armar(String accessKeyId, byte[] paquete, byte[] psk) {
        String paqueteBase64 = Base64.getEncoder().encodeToString(paquete);
        String datosFirmados = accessKeyId + SEPARADOR + paqueteBase64;
        String hmacBase64 = Base64.getEncoder().encodeToString(calcularHmac(datosFirmados, psk));
        return (datosFirmados + SEPARADOR + hmacBase64).getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] abrir(byte[] sobre, String accessKeyIdEsperado, byte[] psk) {
        String[] partes = new String(sobre, StandardCharsets.UTF_8).split("\\|", -1);
        if (partes.length != 3) {
            throw new SecurityException("Formato de sobre invalido");
        }
        String accessKeyId = partes[0];
        String paqueteBase64 = partes[1];
        String hmacBase64 = partes[2];

        if (!MessageDigest.isEqual(
                accessKeyId.getBytes(StandardCharsets.UTF_8),
                accessKeyIdEsperado.getBytes(StandardCharsets.UTF_8))) {
            throw new SecurityException("Access Key ID no reconocido");
        }

        byte[] hmacEsperado = calcularHmac(accessKeyId + SEPARADOR + paqueteBase64, psk);
        byte[] hmacRecibido = decodificar(hmacBase64);
        if (!MessageDigest.isEqual(hmacEsperado, hmacRecibido)) {
            throw new SecurityException("HMAC invalido");
        }
        return decodificar(paqueteBase64);
    }

    private static byte[] calcularHmac(String datos, byte[] psk) {
        try {
            Mac mac = Mac.getInstance(ALGORITMO);
            mac.init(new SecretKeySpec(psk, ALGORITMO));
            return mac.doFinal(datos.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException | InvalidKeyException ex) {
            throw new IllegalStateException("No se pudo calcular el HMAC", ex);
        }
    }

    private static byte[] decodificar(String base64) {
        try {
            return Base64.getDecoder().decode(base64);
        } catch (IllegalArgumentException ex) {
            throw new SecurityException("Base64 invalido en el sobre");
        }
    }
}
