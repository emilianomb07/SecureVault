package securevault.servidor.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import securevault.servidor.dominio.RegistroBitacora;

public final class BitacoraDAO {

    public List<RegistroBitacora> listar(Connection conexion) throws SQLException {
        List<RegistroBitacora> registros = new ArrayList<>();
        String sql = "SELECT id_evento, fecha_evento, id_usuario, username_actor, accion, recurso, "
                + "resultado, detalle, hash_anterior, hash_actual FROM bitacora_seguridad ORDER BY id_evento ASC";
        try (PreparedStatement consulta = conexion.prepareStatement(sql); ResultSet r = consulta.executeQuery()) {
            while (r.next()) {
                int usuario = r.getInt(3);
                Integer idUsuario = r.wasNull() ? null : usuario;
                registros.add(new RegistroBitacora(r.getLong(1), r.getString(2), idUsuario, r.getString(4),
                        r.getString(5), r.getString(6), r.getString(7), r.getString(8), r.getString(9), r.getString(10)));
            }
        }
        return registros;
    }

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
