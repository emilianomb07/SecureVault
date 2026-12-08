package securevault.cliente.modelo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import securevault.cliente.modelo.pojo.DocumentoResumen;
import securevault.cliente.modelo.pojo.DocumentoDescargado;
import securevault.cliente.modelo.pojo.OrdenDetalle;
import securevault.cliente.modelo.pojo.OrdenResumen;
import securevault.cliente.protocolo.DatosOrdenes;
import securevault.cliente.utilidades.DocumentosTemporales;

public final class ConsultaOrdenTest {

    private static int pruebas;
    private ConsultaOrdenTest() { }

    public static void main(String[] args) throws Exception {
        String orden = unir("42", "operador01", "12.50", "Empresa | Norte", "PENDIENTE", "1800000000000");
        List<OrdenResumen> lista = DatosOrdenes.leerLista(unir("1", orden).getBytes(StandardCharsets.UTF_8));
        comprobar(lista.size() == 1 && lista.get(0).getId() == 42
                && lista.get(0).getBeneficiario().equals("Empresa | Norte"), "No se recupero la lista.");
        comprobar(DatosOrdenes.leerLista(unir("0").getBytes(StandardCharsets.UTF_8)).isEmpty(), "Lista vacia invalida.");
        rechazar(() -> DatosOrdenes.leerLista(unir("2147483647").getBytes(StandardCharsets.UTF_8)));
        rechazar(() -> DatosOrdenes.leerLista(unir("2", orden).getBytes(StandardCharsets.UTF_8)));
        rechazar(() -> DatosOrdenes.leerLista("@@@".getBytes(StandardCharsets.UTF_8)));
        String doc = unir("7", "respaldo.pdf", "pdf", "8");
        byte[] detalle = unir("42", "operador01", "12.50", "Empresa | Norte", "Compra\nmensual",
                "1800000000000", "PENDIENTE", "1", doc).getBytes(StandardCharsets.UTF_8);
        OrdenDetalle datos = DatosOrdenes.leerDetalle(detalle, 42);
        comprobar(datos.getDescripcion().contains("\n") && datos.getDocumentos().get(0).getId() == 7,
                "No se recupero el detalle.");
        rechazar(() -> DatosOrdenes.leerDetalle(detalle, 43));
        rechazar(() -> DatosOrdenes.leerDetalle(unir("42", "operador01", "12.50", "A", "B",
                "1800000000000", "PENDIENTE", "5", doc).getBytes(StandardCharsets.UTF_8), 42));
        byte[] pdf = "%PDF-1.4".getBytes(StandardCharsets.US_ASCII);
        DocumentoResumen resumen = datos.getDocumentos().get(0);
        DocumentoDescargado descargado = DatosOrdenes.leerDocumento(unir("respaldo.pdf", "pdf",
                new String(pdf, StandardCharsets.US_ASCII)).getBytes(StandardCharsets.UTF_8), resumen);
        comprobar(descargado.getContenido()[0] == '%', "No se recupero el documento.");
        rechazar(() -> DatosOrdenes.leerDocumento(unir("otro.pdf", "pdf", "%PDF-1.4").getBytes(StandardCharsets.UTF_8), resumen));
        rechazar(() -> DatosOrdenes.leerDocumento(unir("respaldo.pdf", "png", "%PDF-1.4").getBytes(StandardCharsets.UTF_8), resumen));
        rechazar(() -> DatosOrdenes.leerDocumento(unir("respaldo.pdf", "pdf", "%PDF-").getBytes(StandardCharsets.UTF_8), resumen));
        rechazar(() -> new DocumentoResumen(1, "../fuera.pdf", "pdf", 8));
        rechazar(() -> new DocumentoResumen(1, "a.exe", "exe", 8));
        rechazar(() -> new DocumentoDescargado(resumen, "MZ123456".getBytes(StandardCharsets.US_ASCII)));
        DocumentoDescargado nombreNoUsado = new DocumentoDescargado(new DocumentoResumen(9, "nombre.exe", "pdf", 8), pdf);
        Path ruta;
        Path carpeta;
        DocumentosTemporales temporales = new DocumentosTemporales();
        try {
            ruta = temporales.guardar(nombreNoUsado);
            carpeta = ruta.getParent();
            comprobar(Files.exists(ruta) && ruta.getFileName().toString().endsWith(".pdf")
                    && !ruta.getFileName().toString().equals("nombre.exe"), "Se uso el nombre remoto como ruta o extension.");
            comprobar(java.util.Arrays.equals(Files.readAllBytes(ruta), pdf), "El archivo temporal cambio el contenido.");
        } finally { temporales.close(); }
        comprobar(!Files.exists(ruta) && !Files.exists(carpeta), "No se limpiaron los temporales.");
        VisorSinAplicacion sinVisor = new VisorSinAplicacion();
        try {
            rechazar(() -> sinVisor.abrir(descargado));
            comprobar(!Files.exists(sinVisor.archivo), "El fallo de apertura dejo el respaldo guardado.");
        } finally { sinVisor.close(); }
        byte[] consulta = DatosOrdenes.codificarIdentificador("token", 42);
        comprobar(new String(consulta, StandardCharsets.UTF_8).equals(unir("token", "42")), "La solicitud no coincide con el servidor.");
        System.out.println("Pruebas de consulta y documentos superadas: " + pruebas + ".");
    }

    private static String unir(String... campos) {
        StringBuilder texto = new StringBuilder();
        for (String campo : campos) {
            if (texto.length() > 0) { texto.append('|'); }
            texto.append(Base64.getEncoder().encodeToString(campo.getBytes(StandardCharsets.UTF_8)));
        }
        return texto.toString();
    }
    private static void comprobar(boolean valor, String mensaje) {
        if (!valor) { throw new AssertionError(mensaje); }
        pruebas++;
    }
    private static void rechazar(Accion accion) throws Exception {
        try { accion.ejecutar(); } catch (IOException | IllegalArgumentException ex) { pruebas++; return; }
        throw new AssertionError("Se aceptaron datos invalidos.");
    }
    private interface Accion { void ejecutar() throws Exception; }

    private static final class VisorSinAplicacion extends DocumentosTemporales {
        private Path archivo;
        @Override protected void abrirArchivo(Path archivo) throws IOException {
            this.archivo = archivo;
            throw new IOException("No hay visor de prueba.");
        }
    }
}
