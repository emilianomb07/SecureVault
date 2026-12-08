package securevault.servidor.seguridad;

import java.security.SecureRandom;

public final class CodigoVerificacion {

    private static final SecureRandom AZAR = new SecureRandom();

    private CodigoVerificacion() {
    }

    public static char[] generar() {
        char[] codigo = new char[6];
        for (int i = 0; i < codigo.length; i++) {
            codigo[i] = (char) ('0' + AZAR.nextInt(10));
        }
        return codigo;
    }
}
