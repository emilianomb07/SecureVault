package securevault.cliente.modelo.pojo;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class OrdenDetalle {

    private final OrdenResumen resumen;
    private final String descripcion;
    private final List<DocumentoResumen> documentos;

    public OrdenDetalle(OrdenResumen resumen, String descripcion, List<DocumentoResumen> documentos) {
        if (resumen == null || descripcion == null || descripcion.trim().isEmpty() || descripcion.length() > 500
                || documentos == null || documentos.isEmpty() || documentos.size() > 5 || documentos.contains(null)) {
            throw new IllegalArgumentException("Detalle de orden inválido.");
        }
        this.resumen = resumen;
        this.descripcion = descripcion;
        this.documentos = Collections.unmodifiableList(new ArrayList<>(documentos));
    }

    public OrdenResumen getResumen() { return resumen; }
    public String getDescripcion() { return descripcion; }
    public List<DocumentoResumen> getDocumentos() { return documentos; }
}
