package securevault.servidor.operaciones;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import securevault.servidor.datos.BitacoraDAO;
import securevault.servidor.datos.ConexionBD;
import securevault.servidor.protocolo.DatosBitacora;

public final class ServicioBitacora {

    private final ConexionBD bd;
    private final BitacoraDAO dao = new BitacoraDAO();

    public ServicioBitacora(ConexionBD bd) { this.bd = bd; }

    public byte[] consultar(int maximoRespuesta) throws SQLException, IOException {
        try (Connection conexion = bd.obtenerConexion()) {
            return DatosBitacora.codificar(dao.listar(conexion), maximoRespuesta);
        }
    }
}
