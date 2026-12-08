package securevault.servidor.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public final class TokenRevocadoDAO {

    private static final String SQL_EXISTE =
            "SELECT 1 FROM tokens_revocados WHERE jti = ? LIMIT 1";
    private static final String SQL_INSERTAR =
            "INSERT INTO tokens_revocados (jti, id_usuario, fecha_expiracion) VALUES (?, ?, ?)";

    public boolean estaRevocado(Connection conexion, String jti) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(SQL_EXISTE)) {
            consulta.setString(1, jti);
            try (ResultSet resultado = consulta.executeQuery()) {
                return resultado.next();
            }
        }
    }

    public boolean revocar(Connection conexion, String jti, int idUsuario, long fechaExpiracion)
            throws SQLException {
        if (estaRevocado(conexion, jti)) {
            return false;
        }
        try (PreparedStatement insercion = conexion.prepareStatement(SQL_INSERTAR)) {
            insercion.setString(1, jti);
            insercion.setInt(2, idUsuario);
            insercion.setLong(3, fechaExpiracion);
            insercion.executeUpdate();
            return true;
        }
    }
}
