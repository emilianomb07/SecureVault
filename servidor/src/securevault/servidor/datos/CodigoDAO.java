package securevault.servidor.datos;

public final class CodigoDAO {

    private final ConexionBD conexionBD;

    public CodigoDAO() {
        this.conexionBD = ConexionBD.obtenerInstancia();
    }
}
