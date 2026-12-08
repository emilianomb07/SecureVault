package securevault.servidor.protocolo;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;

public final class Firmas {

    private static final String ALGORITMO = "SHA256withRSA";
    private static final String SEPARADOR = "|";

    private Firmas() {
    }

    public static String formatearMonto(BigDecimal monto) {
        if (monto == null) {
            throw new IllegalArgumentException("El monto es obligatorio.");
        }
        return monto.setScale(2, RoundingMode.UNNECESSARY).toPlainString();
    }

    public static byte[] cadenaOrden(
            String usuario,
            String monto,
            String beneficiario,
            String descripcion,
            long fecha) {
        validarNoNulos(usuario, monto, beneficiario, descripcion);
        return unirBase64("ORDEN", usuario, monto, beneficiario, descripcion, Long.toString(fecha));
    }

    public static byte[] cadenaResolucion(
            int idOrden,
            String usuarioAutorizador,
            String decision,
            long fecha) {
        if (idOrden <= 0) {
            throw new IllegalArgumentException("El identificador de orden debe ser positivo.");
        }
        validarNoNulos(usuarioAutorizador, decision);
        return unirBase64(
                "RESOLUCION",
                Integer.toString(idOrden),
                usuarioAutorizador,
                decision,
                Long.toString(fecha));
    }

    public static String firmar(byte[] cadena, PrivateKey llavePrivada) {
        if (cadena == null || llavePrivada == null) {
            throw new IllegalArgumentException("La cadena y la llave privada son obligatorias.");
        }
        try {
            Signature firma = Signature.getInstance(ALGORITMO);
            firma.initSign(llavePrivada);
            firma.update(cadena);
            return Base64.getEncoder().encodeToString(firma.sign());
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("No se pudo firmar la cadena.", ex);
        }
    }

    public static boolean verificar(byte[] cadena, String firmaBase64, PublicKey llavePublica) {
        if (cadena == null || firmaBase64 == null || firmaBase64.isEmpty() || llavePublica == null) {
            return false;
        }
        byte[] firmaBytes;
        try {
            firmaBytes = Base64.getDecoder().decode(firmaBase64);
        } catch (IllegalArgumentException ex) {
            return false;
        }
        try {
            Signature firma = Signature.getInstance(ALGORITMO);
            firma.initVerify(llavePublica);
            firma.update(cadena);
            return firma.verify(firmaBytes);
        } catch (GeneralSecurityException ex) {
            return false;
        }
    }

    private static void validarNoNulos(String... valores) {
        for (String valor : valores) {
            if (valor == null) {
                throw new IllegalArgumentException("Ningun campo para firmar puede ser nulo.");
            }
        }
    }

    private static byte[] unirBase64(String... componentes) {
        StringBuilder constructor = new StringBuilder();
        for (int i = 0; i < componentes.length; i++) {
            if (i > 0) {
                constructor.append(SEPARADOR);
            }
            constructor.append(Base64.getEncoder().encodeToString(
                    componentes[i].getBytes(StandardCharsets.UTF_8)));
        }
        return constructor.toString().getBytes(StandardCharsets.UTF_8);
    }
}
