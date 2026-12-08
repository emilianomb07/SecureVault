package securevault.cliente.modelo.pojo;

public final class DocumentoResumen {

    private final int id;
    private final String nombre;
    private final String tipo;
    private final int tamano;

    public DocumentoResumen(int id, String nombre, String tipo, int tamano) {
        if (id <= 0 || nombre == null || nombre.trim().isEmpty() || nombre.length() > 150
                || nombre.contains("/") || nombre.contains("\\") || nombre.contains("..")
                || !("pdf".equals(tipo) || "jpg".equals(tipo) || "png".equals(tipo))
                || tamano <= 0 || tamano > DocumentoAdjunto.TAMANO_MAXIMO_BYTES) {
            throw new IllegalArgumentException("Información de documento inválida.");
        }
        for (char c : nombre.toCharArray()) {
            if (c < 32 || c == 127) { throw new IllegalArgumentException("Nombre de documento inválido."); }
        }
        this.id = id;
        this.nombre = nombre;
        this.tipo = tipo;
        this.tamano = tamano;
    }

    public int getId() { return id; }
    public String getNombre() { return nombre; }
    public String getTipo() { return tipo; }
    public int getTamano() { return tamano; }
}
