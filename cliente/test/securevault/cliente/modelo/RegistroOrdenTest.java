package securevault.cliente.modelo;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;
import securevault.cliente.modelo.pojo.DocumentoAdjunto;
import securevault.cliente.modelo.pojo.OrdenRegistro;
import securevault.cliente.protocolo.DatosOrdenes;
import securevault.cliente.protocolo.Firmas;

public final class RegistroOrdenTest {

    private static int pruebas;

    private RegistroOrdenTest() { }

    public static void main(String[] args) throws Exception {
        probarDatos();
        probarDocumentos();
        probarContratoYFirma();
        System.out.println("Pruebas de registro de orden superadas: " + pruebas + ".");
    }

    private static void probarDatos() throws Exception {
        List<DocumentoAdjunto> documentos = Collections.singletonList(pdf());
        OrdenRegistro orden = new OrdenRegistro("12.5", "Empresa | Norte", "Compra\nmensual", documentos);
        comprobar("12.50".equals(orden.getMonto()), "No se normalizo el monto.");
        comprobar("12.50".equals(new securevault.servidor.dominio.Monto(orden.getMonto()).getTextoExacto()),
                "El servidor rechaza el monto del cliente.");
        comprobar("1.00".equals(new OrdenRegistro("0001", "A", "B", documentos).getMonto()),
                "No se eliminaron ceros iniciales antes de firmar.");
        for (String monto : new String[] {"0", "-1", "1.001", "1,20", "1e3", "1000000000000", ""}) {
            rechazar(() -> new OrdenRegistro(monto, "A", "B", documentos));
        }
        rechazar(() -> new OrdenRegistro("1", " ", "B", documentos));
        rechazar(() -> new OrdenRegistro("1", "A\nB", "B", documentos));
        rechazar(() -> new OrdenRegistro("1", "A", " ", documentos));
        rechazar(() -> new OrdenRegistro("1", "A", "B", Collections.emptyList()));
        rechazar(() -> new OrdenRegistro("1", "A", "B", Collections.nCopies(6, pdf())));
        comprobar(new OrdenRegistro("1", "A", "B", Collections.nCopies(5, pdf())).getDocumentos().size() == 5,
                "No se admitieron cinco documentos.");
        List<DocumentoAdjunto> lista = new ArrayList<>(documentos);
        OrdenRegistro captura = new OrdenRegistro("1", "A", "B", lista);
        lista.clear();
        comprobar(captura.getDocumentos().size() == 1, "La captura cambio despues de revisar.");
        try { captura.getDocumentos().clear(); throw new AssertionError("La captura es mutable."); }
        catch (UnsupportedOperationException ex) { pruebas++; }
    }

    private static void probarDocumentos() throws Exception {
        byte[] origen = "%PDF-1.4".getBytes(StandardCharsets.US_ASCII);
        DocumentoAdjunto doc = new DocumentoAdjunto("respaldo.PDF", origen);
        Arrays.fill(origen, (byte) 0);
        byte[] copia = doc.getContenido();
        copia[0] = 0;
        comprobar(doc.getContenido()[0] == '%' && doc.getTipo().equals("pdf"), "Se modifico el adjunto desde fuera.");
        new securevault.servidor.dominio.DocumentoRespaldo(doc.getNombre(), doc.getTipo(), doc.getContenido());
        comprobar(new DocumentoAdjunto("foto.JPEG", new byte[] {(byte) 255, (byte) 216, (byte) 255})
                .getTipo().equals("jpg"), "JPEG no se normalizo a JPG.");
        rechazar(() -> new DocumentoAdjunto("a.pdf", new byte[] {1, 2, 3}));
        rechazar(() -> new DocumentoAdjunto("a.exe", doc.getContenido()));
        rechazar(() -> new DocumentoAdjunto("../a.pdf", doc.getContenido()));
        rechazar(() -> new DocumentoAdjunto("a.pdf", new byte[0]));
        byte[] maximo = new byte[DocumentoAdjunto.TAMANO_MAXIMO_BYTES];
        System.arraycopy(doc.getContenido(), 0, maximo, 0, doc.getTamanoBytes());
        comprobar(new DocumentoAdjunto("maximo.pdf", maximo).getTamanoBytes() == 2097152,
                "Se rechazo el tamano maximo valido.");
        rechazar(() -> new DocumentoAdjunto("grande.pdf", Arrays.copyOf(maximo, maximo.length + 1)));
        Path temporal = Files.createTempDirectory("securevault-adjuntos-");
        try {
            Path ruta = temporal.resolve("archivo.pdf");
            Files.write(ruta, doc.getContenido());
            comprobar(Arrays.equals(DocumentoAdjunto.cargar(ruta).getContenido(), doc.getContenido()),
                    "La lectura altero el documento.");
            Files.write(ruta, new byte[0]);
            rechazar(() -> DocumentoAdjunto.cargar(ruta));
            Files.write(ruta, Arrays.copyOf(maximo, maximo.length + 1));
            rechazar(() -> DocumentoAdjunto.cargar(ruta));
        } finally {
            Arrays.fill(maximo, (byte) 0);
            try (Stream<Path> archivos = Files.walk(temporal)) {
                for (Path archivo : (Iterable<Path>) archivos.sorted(Comparator.reverseOrder())::iterator) { Files.delete(archivo); }
            }
        }
    }

    private static void probarContratoYFirma() throws Exception {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair par = generador.generateKeyPair();
        OrdenRegistro orden = new OrdenRegistro("12.5", "Empresa | Norte", "Compra\nmensual", Collections.singletonList(pdf()));
        long fecha = 1800000000000L;
        byte[] cadena = Firmas.cadenaOrden("operador01", orden.getMonto(), orden.getBeneficiario(), orden.getDescripcion(), fecha);
        byte[] esperada = securevault.servidor.protocolo.Firmas.cadenaOrden(
                "operador01", orden.getMonto(), orden.getBeneficiario(), orden.getDescripcion(), fecha);
        comprobar(Arrays.equals(cadena, esperada), "La cadena firmada no coincide con el servidor.");
        String firma = Firmas.firmar(cadena, par.getPrivate());
        comprobar(securevault.servidor.protocolo.Firmas.verificar(esperada, firma, par.getPublic()),
                "El servidor no pudo verificar la firma del cliente.");
        byte[] cuerpo = DatosOrdenes.codificarRegistro("token", orden, fecha, firma);
        String[] campos = new String(cuerpo, StandardCharsets.UTF_8).split("\\|", -1);
        comprobar(campos.length == 8 && texto(campos[1]).equals("12.50")
                && texto(campos[2]).equals("Empresa | Norte") && texto(campos[6]).equals("1"),
                "El registro no coincide con el contrato del servidor.");
        String[] documento = texto(campos[7]).split("\\|", -1);
        comprobar(documento.length == 3 && texto(documento[0]).equals("respaldo.pdf")
                && Arrays.equals(Base64.getDecoder().decode(documento[2]), pdf().getContenido()),
                "El documento no coincide con el contrato.");
        byte[] alterada = Firmas.cadenaOrden("operador01", "12.51", orden.getBeneficiario(), orden.getDescripcion(), fecha);
        comprobar(!securevault.servidor.protocolo.Firmas.verificar(alterada, firma, par.getPublic()),
                "La firma acepto un monto alterado.");
        Arrays.fill(cuerpo, (byte) 0);
    }

    private static DocumentoAdjunto pdf() {
        return new DocumentoAdjunto("respaldo.pdf", "%PDF-1.4".getBytes(StandardCharsets.US_ASCII));
    }

    private static String texto(String base64) { return new String(Base64.getDecoder().decode(base64), StandardCharsets.UTF_8); }
    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) { throw new AssertionError(mensaje); }
        pruebas++;
    }
    private static void rechazar(Accion accion) throws Exception {
        try { accion.ejecutar(); } catch (IllegalArgumentException ex) { pruebas++; return; }
        throw new AssertionError("Se aceptaron datos invalidos.");
    }
    private interface Accion { void ejecutar() throws Exception; }
}
