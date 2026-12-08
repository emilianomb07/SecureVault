package securevault.servidor.protocolo;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

public final class Llaves {

    private Llaves() {
    }

    public static PublicKey cargarPublica(Path ruta) throws IOException, GeneralSecurityException {
        byte[] datos = leer(ruta);
        try {
            PublicKey llave = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(datos));
            validar((RSAKey) llave);
            return llave;
        } finally {
            Arrays.fill(datos, (byte) 0);
        }
    }

    public static PublicKey publicaDesdeBase64(String base64) throws GeneralSecurityException {
        if (base64 == null || base64.trim().isEmpty()) {
            throw new IllegalArgumentException("La llave publica en Base64 es obligatoria.");
        }
        byte[] datos = Base64.getDecoder().decode(base64.trim());
        try {
            PublicKey llave = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(datos));
            validar((RSAKey) llave);
            return llave;
        } finally {
            Arrays.fill(datos, (byte) 0);
        }
    }

    public static PrivateKey cargarPrivada(Path ruta) throws IOException, GeneralSecurityException {
        byte[] datos = leer(ruta);
        try {
            PrivateKey llave = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(datos));
            validar((RSAKey) llave);
            return llave;
        } finally {
            Arrays.fill(datos, (byte) 0);
        }
    }

    private static byte[] leer(Path ruta) throws IOException {
        long longitud = Files.size(ruta);
        if (longitud <= 0 || longitud > 16384) {
            throw new IOException("Archivo de llave invalido.");
        }
        return Files.readAllBytes(ruta);
    }

    private static void validar(RSAKey llave) throws GeneralSecurityException {
        if (llave.getModulus().bitLength() < 2048 || llave.getModulus().bitLength() > 4096) {
            throw new GeneralSecurityException("La llave RSA debe tener entre 2048 y 4096 bits.");
        }
    }
}
