package securevault.cliente.modelo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Base64;
import securevault.cliente.modelo.pojo.Decision;
import securevault.cliente.protocolo.DatosOrdenes;
import securevault.cliente.protocolo.Firmas;
import securevault.servidor.protocolo.DatosResolucion;

public final class ResolucionOrdenTest {

    private static int pruebas;

    private ResolucionOrdenTest() { }

    public static void main(String[] args) throws Exception {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair par = generador.generateKeyPair();
        char[] codigo = {'0', '1', '2', '3', '4', '5'};
        long fecha = System.currentTimeMillis();
        for (Decision decision : Decision.values()) {
            byte[] cadena = Firmas.cadenaResolucion(42, "supervisor01", decision.name(), fecha);
            String firma = Firmas.firmar(cadena, par.getPrivate());
            byte[] solicitud = DatosOrdenes.codificarResolucion("token", 42, decision, fecha, codigo, firma);
            char[] recibido;
            try (DatosResolucion datos = DatosResolucion.leer(solicitud)) {
                recibido = datos.getCodigo();
                comprobar(Arrays.equals(codigo, recibido) && recibido[0] == '0', "Se altero el codigo con cero inicial.");
                comprobar(datos.getIdOrden() == 42 && datos.getToken().equals("token")
                        && datos.getDecision().name().equals(decision.name()) && datos.getFecha() == fecha,
                        "Cliente y servidor discrepan en la resolucion.");
                byte[] cadenaServidor = securevault.servidor.protocolo.Firmas.cadenaResolucion(42,
                        "supervisor01", datos.getDecision().name(), fecha);
                comprobar(securevault.servidor.protocolo.Firmas.verificar(cadenaServidor, datos.getFirma(), par.getPublic()),
                        "El servidor rechazo la firma canonica del cliente.");
                comprobar(!Firmas.verificar(Firmas.cadenaResolucion(43, "supervisor01", decision.name(), fecha),
                        firma, par.getPublic()), "La firma permite cambiar de orden.");
                comprobar(!Firmas.verificar(Firmas.cadenaResolucion(42, "otro", decision.name(), fecha),
                        firma, par.getPublic()), "La firma permite cambiar de usuario.");
                Decision otra = decision == Decision.AUTORIZAR ? Decision.RECHAZAR : Decision.AUTORIZAR;
                comprobar(!Firmas.verificar(Firmas.cadenaResolucion(42, "supervisor01", otra.name(), fecha),
                        firma, par.getPublic()), "La firma permite cambiar de decision.");
            }
            comprobar(Arrays.equals(recibido, new char[6]), "El servidor conservo el codigo al cerrar.");
            String[] campos = new String(solicitud, StandardCharsets.US_ASCII).split("\\|", -1);
            comprobar(campos.length == 6, "Se abandono el formato con separadores.");
            for (String valor : new String[] {"12345", "1234567", "12a456", "１２３４５６", ""}) {
                String[] alterados = campos.clone();
                alterados[4] = Base64.getEncoder().encodeToString(valor.getBytes(StandardCharsets.UTF_8));
                rechazar(String.join("|", alterados).getBytes(StandardCharsets.US_ASCII));
            }
            rechazar((new String(solicitud, StandardCharsets.US_ASCII) + "|").getBytes(StandardCharsets.US_ASCII));
            Arrays.fill(solicitud, (byte) 0);
        }
        rechazar(new byte[16385]);
        rechazar(null);
        try {
            DatosOrdenes.codificarResolucion("token", 42, Decision.AUTORIZAR, fecha, "12a456".toCharArray(), "firma");
            throw new AssertionError("El cliente admitio un codigo no numerico.");
        } catch (IllegalArgumentException ex) { pruebas++; }
        Arrays.fill(codigo, '\0');
        System.out.println("Pruebas de resolucion de orden superadas: " + pruebas + ".");
    }

    private static void rechazar(byte[] contenido) throws Exception {
        try (DatosResolucion datos = DatosResolucion.leer(contenido)) {
            throw new AssertionError("El servidor acepto una resolucion mal formada.");
        } catch (IOException ex) { pruebas++; }
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) { throw new AssertionError(mensaje); }
        pruebas++;
    }
}
