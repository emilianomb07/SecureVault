package securevault.servidor.datos;

public final class OrdenDAO {

    private final ConexionBD conexionBD;

    public OrdenDAO() {
        this.conexionBD = ConexionBD.obtenerInstancia();
    }
}
