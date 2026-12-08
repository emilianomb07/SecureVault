package securevault.servidor.dominio;

import java.math.BigDecimal;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import securevault.servidor.protocolo.Firmas;
import securevault.servidor.seguridad.CifradoReposo;

public final class FirmasReposoDominioTest {

    private FirmasReposoDominioTest() {
    }

    public static void main(String[] args) throws Exception {
        pruebaFirmasOrdenYResolucion();
        pruebaCifradoReposo();
        pruebaPrimitivasDominio();
        pruebaDocumentoRespaldoMagicBytes();

        System.out.println("Pruebas de Firmas, CifradoReposo y dominio superadas: 4 bloques.");
    }

    private static void pruebaFirmasOrdenYResolucion() throws Exception {
        comprobar("23400.00".equals(Firmas.formatearMonto(new BigDecimal("23400.00"))),
                "formatearMonto debe preservar 2 decimales");
        esperarFallo(() -> Firmas.formatearMonto(new BigDecimal("10.123")));

        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair operador = gen.generateKeyPair();
        KeyPair otro = gen.generateKeyPair();

        byte[] cadena = Firmas.cadenaOrden(
                "operador01", "23400.00", "Proveedor | S.A.", "Compra mensual", 1733600000L);
        String firma = Firmas.firmar(cadena, operador.getPrivate());
        comprobar(Firmas.verificar(cadena, firma, operador.getPublic()),
                "La firma de orden valida debe verificarse");
        comprobar(!Firmas.verificar(cadena, firma, otro.getPublic()),
                "La firma no debe verificarse con otra llave publica");

        byte[] alterada = Firmas.cadenaOrden(
                "operador01", "23400.01", "Proveedor | S.A.", "Compra mensual", 1733600000L);
        comprobar(!Firmas.verificar(alterada, firma, operador.getPublic()),
                "Un centavo alterado debe invalidar la firma");

        byte[] resolucion = Firmas.cadenaResolucion(42, "autorizador01", "AUTORIZAR", 1733600500L);
        String firmaRes = Firmas.firmar(resolucion, otro.getPrivate());
        comprobar(Firmas.verificar(resolucion, firmaRes, otro.getPublic()),
                "La firma de resolucion valida debe verificarse");
        comprobar(!Firmas.verificar(cadena, firmaRes, otro.getPublic()),
                "Una firma de resolucion no puede reutilizarse como firma de orden");
    }

    private static void pruebaCifradoReposo() {
        byte[] llave = new byte[16];
        new SecureRandom().nextBytes(llave);
        try (CifradoReposo reposo = new CifradoReposo(llave)) {
            String c1 = reposo.cifrar("23400.00");
            String c2 = reposo.cifrar("23400.00");
            comprobar(c1.contains("|"), "El formato en reposo debe ser B64(IV)|B64(cifrado)");
            comprobar(!c1.equals(c2), "Cada cifrado en reposo debe usar un IV distinto");
            comprobar("23400.00".equals(reposo.descifrar(c1)), "Debe descifrar el texto original");

            int pos = c1.length() - 2;
            String alterado = c1.substring(0, pos) + (c1.charAt(pos) == 'A' ? 'B' : 'A') + c1.substring(pos + 1);
            esperarFallo(() -> reposo.descifrar(alterado));
        }
    }

    private static void pruebaPrimitivasDominio() {
        comprobar(Rol.OPERADOR == Rol.desdeTexto("OPERADOR"), "Rol valido debe parsearse");
        esperarFallo(() -> Rol.desdeTexto("ADMIN"));

        comprobar("AUTORIZADA".equals(Decision.desdeTexto("AUTORIZAR").getEstadoResultante()),
                "AUTORIZAR debe mapear a AUTORIZADA");
        comprobar("RECHAZADA".equals(Decision.desdeTexto("RECHAZAR").getEstadoResultante()),
                "RECHAZAR debe mapear a RECHAZADA");
        esperarFallo(() -> Decision.desdeTexto("APROBAR"));

        comprobar("operador01".equals(new NombreUsuario("operador01").getValor()), "Usuario valido");
        esperarFallo(() -> new NombreUsuario("op 01"));

        comprobar("1500.50".equals(new Monto("1500.50").getTextoExacto()), "Monto valido");
        esperarFallo(() -> new Monto("0.00"));
        esperarFallo(() -> new Monto("-10.00"));
        esperarFallo(() -> new Monto("0010.00"));
        esperarFallo(() -> new Monto("10.5"));

        comprobar("ACME S.A.".equals(new Beneficiario("ACME S.A.").getValor()), "Beneficiario valido");
        esperarFallo(() -> new Beneficiario("   "));
        esperarFallo(() -> new Beneficiario("ACME\u0000S.A."));

        comprobar("Linea 1\nLinea 2".equals(new Descripcion("Linea 1\nLinea 2").getValor()),
                "Descripcion multilinea valida");
        esperarFallo(() -> new Descripcion(""));
    }

    private static void pruebaDocumentoRespaldoMagicBytes() {
        byte[] pdf = new byte[]{'%', 'P', 'D', 'F', '-', '1', '.', '7'};
        byte[] jpg = new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF, 0x00};
        byte[] png = new byte[]{(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A};

        DocumentoRespaldo docPdf = new DocumentoRespaldo("factura.pdf", "pdf", pdf);
        comprobar(docPdf.getTamanoBytes() == pdf.length, "Documento PDF valido");
        comprobar(new DocumentoRespaldo("foto.jpg", "jpg", jpg).getTipo().equals("jpg"), "JPG valido");
        comprobar(new DocumentoRespaldo("recibo.png", "png", png).getTipo().equals("png"), "PNG valido");

        esperarFallo(() -> new DocumentoRespaldo("../secreto.pdf", "pdf", pdf));
        esperarFallo(() -> new DocumentoRespaldo("falso.pdf", "pdf", jpg));
        esperarFallo(() -> new DocumentoRespaldo("script.exe", "exe", pdf));
        esperarFallo(() -> new DocumentoRespaldo("vacio.pdf", "pdf", new byte[0]));
    }

    private static void esperarFallo(Runnable accion) {
        try {
            accion.run();
        } catch (RuntimeException ex) {
            return;
        }
        throw new AssertionError("Se esperaba una excepcion.");
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) {
            throw new AssertionError("Fallo de prueba: " + mensaje);
        }
    }
}
