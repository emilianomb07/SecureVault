package securevault.servidor.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public final class BitacoraDAO {

    public String ultimoHash(Connection conexion) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT hash_actual FROM bitacora_seguridad ORDER BY id_evento DESC LIMIT 1");
             ResultSet r = consulta.executeQuery()) {
            return r.next() ? r.getString(1) : String.format("%064d", 0);
        }
    }

    public void insertar(Connection conexion, String fecha, Integer usuario, String actor,
            String accion, String resultado, String detalle, String anterior, String actual) throws SQLException {
        insertar(conexion, fecha, usuario, actor, accion, "SESION", resultado, detalle, anterior, actual);
    }

    public void insertar(Connection conexion, String fecha, Integer usuario, String actor,
            String accion, String recurso, String resultado, String detalle, String anterior, String actual)
            throws SQLException {
        String sql = "INSERT INTO bitacora_seguridad (fecha_evento, id_usuario, username_actor, "
                + "accion, recurso, resultado, detalle, hash_anterior, hash_actual) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setString(1, fecha);
            consulta.setObject(2, usuario);
            consulta.setString(3, actor);
            consulta.setString(4, accion);
            consulta.setString(5, recurso);
            consulta.setString(6, resultado);
            consulta.setString(7, detalle);
            consulta.setString(8, anterior);
            consulta.setString(9, actual);
            consulta.executeUpdate();
        }
    }
}
