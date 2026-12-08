package securevault.cliente.utilidades;

import java.awt.Desktop;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.Set;
import securevault.cliente.modelo.pojo.DocumentoDescargado;

public class DocumentosTemporales implements AutoCloseable {

    private Path directorio;
    private final Set<Path> archivos = new LinkedHashSet<>();
    private final Set<Path> directorios = new LinkedHashSet<>();

    public synchronized Path guardar(DocumentoDescargado documento) throws IOException {
        if (directorio == null) {
            directorio = Files.createTempDirectory("securevault-respaldos-");
            directorios.add(directorio);
            directorio.toFile().deleteOnExit();
        }
        Path archivo = Files.createTempFile(directorio, "respaldo-", "." + documento.getResumen().getTipo());
        archivos.add(archivo);
        archivo.toFile().deleteOnExit();
        byte[] contenido = documento.getContenido();
        try { Files.write(archivo, contenido); return archivo; }
        finally { Arrays.fill(contenido, (byte) 0); }
    }

    public void abrir(DocumentoDescargado documento) throws IOException {
        Path archivo = guardar(documento);
        try { abrirArchivo(archivo); }
        catch (IOException | RuntimeException ex) {
            synchronized (this) {
                try { Files.deleteIfExists(archivo); archivos.remove(archivo); }
                catch (IOException fallo) { ex.addSuppressed(fallo); }
            }
            throw ex;
        }
    }

    protected void abrirArchivo(Path archivo) throws IOException {
        if (!Desktop.isDesktopSupported() || !Desktop.getDesktop().isSupported(Desktop.Action.OPEN)) {
            throw new IOException("No hay un visor de documentos disponible.");
        }
        Desktop.getDesktop().open(archivo.toFile());
    }

    @Override
    public synchronized void close() throws IOException {
        directorio = null;
        IOException fallo = null;
        Iterator<Path> pendientes = archivos.iterator();
        while (pendientes.hasNext()) {
            try { Files.deleteIfExists(pendientes.next()); pendientes.remove(); }
            catch (IOException ex) { fallo = ex; }
        }
        Iterator<Path> carpetas = directorios.iterator();
        while (carpetas.hasNext()) {
            try { Files.deleteIfExists(carpetas.next()); carpetas.remove(); }
            catch (IOException ex) { fallo = ex; }
        }
        if (fallo != null) { throw fallo; }
    }
}
