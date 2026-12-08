package securevault.servidor.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public final class CodigoDAO {

    public int registrar(Connection conexion, int usuario, String hash, String sal, long expiracion)
            throws SQLException {
        String sql = "INSERT INTO codigos_verificacion "
                + "(id_usuario, proposito, codigo_hash, codigo_salt, fecha_expiracion) VALUES (?, 'LOGIN', ?, ?, ?)";
        try (PreparedStatement consulta = conexion.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            consulta.setInt(1, usuario);
            consulta.setString(2, hash);
            consulta.setString(3, sal);
            consulta.setLong(4, expiracion);
            consulta.executeUpdate();
            try (ResultSet resultado = consulta.getGeneratedKeys()) {
                if (!resultado.next()) { throw new SQLException("No se obtuvo el identificador del codigo."); }
                return resultado.getInt(1);
            }
        }
    }

    public Registro buscarParaActualizar(Connection conexion, int id, int usuario) throws SQLException {
        String sql = "SELECT codigo_hash, codigo_salt, fecha_expiracion, intentos, usado "
                + "FROM codigos_verificacion WHERE id_codigo = ? AND id_usuario = ? AND proposito = 'LOGIN' FOR UPDATE";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setInt(1, id);
            consulta.setInt(2, usuario);
            try (ResultSet r = consulta.executeQuery()) {
                return r.next() ? new Registro(r.getString(1), r.getString(2), r.getLong(3),
                        r.getInt(4), r.getBoolean(5)) : null;
            }
        }
    }

    public void marcarUsado(Connection conexion, int id) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "UPDATE codigos_verificacion SET usado = 1 WHERE id_codigo = ?")) {
            consulta.setInt(1, id);
            consulta.executeUpdate();
        }
    }

    public void registrarIntento(Connection conexion, int id) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "UPDATE codigos_verificacion SET intentos = intentos + 1 WHERE id_codigo = ?")) {
            consulta.setInt(1, id);
            consulta.executeUpdate();
        }
    }

    public int registrarResolucion(
            Connection conexion,
            int usuario,
            int idOrden,
            String decision,
            String hash,
            String sal,
            long expiracion) throws SQLException {
        String sql = "INSERT INTO codigos_verificacion "
                + "(id_usuario, proposito, id_orden, decision, codigo_hash, codigo_salt, fecha_expiracion) "
                + "VALUES (?, 'RESOLUCION', ?, ?, ?, ?, ?)";
        try (PreparedStatement consulta = conexion.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            consulta.setInt(1, usuario);
            consulta.setInt(2, idOrden);
            consulta.setString(3, decision);
            consulta.setString(4, hash);
            consulta.setString(5, sal);
            consulta.setLong(6, expiracion);
            consulta.executeUpdate();
            try (ResultSet resultado = consulta.getGeneratedKeys()) {
                if (!resultado.next()) { throw new SQLException("No se obtuvo el identificador del codigo."); }
                return resultado.getInt(1);
            }
        }
    }

    public RegistroResolucion buscarUltimaResolucionParaActualizar(
            Connection conexion,
            int usuario,
            int idOrden,
            String decision) throws SQLException {
        String sql = "SELECT id_codigo, codigo_hash, codigo_salt, fecha_expiracion, intentos, usado "
                + "FROM codigos_verificacion "
                + "WHERE id_usuario = ? AND proposito = 'RESOLUCION' AND id_orden = ? AND decision = ? "
                + "ORDER BY id_codigo DESC LIMIT 1 FOR UPDATE";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setInt(1, usuario);
            consulta.setInt(2, idOrden);
            consulta.setString(3, decision);
            try (ResultSet r = consulta.executeQuery()) {
                return r.next() ? new RegistroResolucion(r.getInt(1), r.getString(2), r.getString(3),
                        r.getLong(4), r.getInt(5), r.getBoolean(6)) : null;
            }
        }
    }

    public static final class Registro {
        public final String hash;
        public final String sal;
        public final long expiracion;
        public final int intentos;
        public final boolean usado;

        private Registro(String hash, String sal, long expiracion, int intentos, boolean usado) {
            this.hash = hash;
            this.sal = sal;
            this.expiracion = expiracion;
            this.intentos = intentos;
            this.usado = usado;
        }
    }

    public static final class RegistroResolucion {
        public final int idCodigo;
        public final String hash;
        public final String sal;
        public final long expiracion;
        public final int intentos;
        public final boolean usado;

        private RegistroResolucion(
                int idCodigo,
                String hash,
                String sal,
                long expiracion,
                int intentos,
                boolean usado) {
            this.idCodigo = idCodigo;
            this.hash = hash;
            this.sal = sal;
            this.expiracion = expiracion;
            this.intentos = intentos;
            this.usado = usado;
        }
    }
}
