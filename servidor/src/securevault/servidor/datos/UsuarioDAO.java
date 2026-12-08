package securevault.servidor.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import securevault.servidor.dominio.Usuario;

public final class UsuarioDAO {

    public Usuario buscar(Connection conexion, String username) throws SQLException {
        return consultar(conexion, "u.username = ?", username);
    }

    public Usuario buscarPorId(Connection conexion, int id) throws SQLException {
        return consultar(conexion, "u.id_usuario = ?", id);
    }

    private Usuario consultar(Connection conexion, String condicion, Object parametro) throws SQLException {
        String sql = "SELECT u.id_usuario, u.username, u.correo, u.password_hash, u.password_salt, "
                + "r.nombre_rol FROM usuarios u JOIN roles r ON r.id_rol = u.id_rol WHERE " + condicion;
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setObject(1, parametro);
            try (ResultSet resultado = consulta.executeQuery()) {
                if (!resultado.next()) { return null; }
                return new Usuario(resultado.getInt("id_usuario"), resultado.getString("username"),
                        resultado.getString("correo"), resultado.getString("nombre_rol"),
                        resultado.getString("password_hash"), resultado.getString("password_salt"));
            }
        }
    }
}
