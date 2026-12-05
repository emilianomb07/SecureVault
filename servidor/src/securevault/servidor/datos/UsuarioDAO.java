package securevault.servidor.datos;

public final class UsuarioDAO {

    private final ConexionBD conexionBD;

    public UsuarioDAO() {
        this.conexionBD = ConexionBD.obtenerInstancia();
    }
}
