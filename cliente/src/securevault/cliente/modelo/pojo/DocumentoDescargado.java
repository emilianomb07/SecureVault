package securevault.cliente.modelo.pojo;

public final class DocumentoDescargado {

    private final DocumentoResumen resumen;
    private final DocumentoAdjunto datos;

    public DocumentoDescargado(DocumentoResumen resumen, byte[] contenido) {
        if (resumen == null || contenido == null || contenido.length != resumen.getTamano()) {
            throw new IllegalArgumentException("El documento no coincide con la información consultada.");
        }
        this.resumen = resumen;
        datos = new DocumentoAdjunto("respaldo." + resumen.getTipo(), contenido);
    }

    public DocumentoResumen getResumen() { return resumen; }
    public byte[] getContenido() { return datos.getContenido(); }
}
