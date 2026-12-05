package securevault.servidor.datos;

public final class TokenRevocadoDAO {

    private final ConexionBD conexionBD;

    public TokenRevocadoDAO() {
        this.conexionBD = ConexionBD.obtenerInstancia();
    }
}
