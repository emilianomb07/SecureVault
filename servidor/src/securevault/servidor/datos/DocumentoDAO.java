package securevault.servidor.datos;

public final class DocumentoDAO {

    private final ConexionBD conexionBD;

    public DocumentoDAO() {
        this.conexionBD = ConexionBD.obtenerInstancia();
    }
}
