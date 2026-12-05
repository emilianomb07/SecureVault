package securevault.servidor.datos;

public final class BitacoraDAO {

    private final ConexionBD conexionBD;

    public BitacoraDAO() {
        this.conexionBD = ConexionBD.obtenerInstancia();
    }
}
