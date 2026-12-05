package securevault.servidor.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import securevault.servidor.configuracion.Configuracion;

public final class ConexionBDTest {

    private ConexionBDTest() {
    }

    public static void main(String[] args) throws Exception {
        Configuracion config = Configuracion.cargar();
        ConexionBD conexionBD = ConexionBD.obtenerInstancia(config);

        pruebaSingleton(conexionBD);
        pruebaPingConexion(conexionBD);
        pruebaRolesSemilla(conexionBD);
        pruebaUsuariosSemilla(conexionBD);
        pruebaMenorPrivilegioBitacora(conexionBD);
        pruebaMenorPrivilegioUsuarios(conexionBD);
        pruebaMenorPrivilegioDeleteOrdenes(conexionBD);

        System.out.println("Pruebas de ConexionBD superadas: 7.");
    }

    private static void pruebaSingleton(ConexionBD conexionBD) {
        comprobar(ConexionBD.obtenerInstancia() == conexionBD,
                "ConexionBD debe devolver siempre la misma instancia Singleton.");
    }

    private static void pruebaPingConexion(ConexionBD conexionBD) throws SQLException {
        comprobar(conexionBD.probarConexion(), "La prueba SELECT 1 no devolvio 1.");
    }

    private static void pruebaRolesSemilla(ConexionBD conexionBD) throws SQLException {
        List<String> roles = new ArrayList<>();
        String sql = "SELECT nombre_rol FROM roles ORDER BY id_rol";
        try (Connection conn = conexionBD.obtenerConexion();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                roles.add(rs.getString("nombre_rol"));
            }
        }
        comprobar(roles.size() == 3, "Se esperaban 3 roles, se encontraron: " + roles.size());
        comprobar(roles.contains("OPERADOR"), "Falta rol OPERADOR.");
        comprobar(roles.contains("AUTORIZADOR"), "Falta rol AUTORIZADOR.");
        comprobar(roles.contains("AUDITOR"), "Falta rol AUDITOR.");
    }

    private static void pruebaUsuariosSemilla(ConexionBD conexionBD) throws SQLException {
        int total = 0;
        String sql = "SELECT COUNT(*) AS total FROM usuarios";
        try (Connection conn = conexionBD.obtenerConexion();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                total = rs.getInt("total");
            }
        }
        comprobar(total >= 4, "Se esperaban al menos 4 usuarios semilla, se encontraron: " + total);
    }

    private static void pruebaMenorPrivilegioBitacora(ConexionBD conexionBD) {
        comprobarPermisoDenegado(
                conexionBD,
                "UPDATE bitacora_seguridad SET detalle = ? WHERE id_evento = ?",
                ps -> {
                    ps.setString(1, "tampering");
                    ps.setLong(2, 1L);
                },
                "sv_core_app no debe tener permiso UPDATE en bitacora_seguridad.");
    }

    private static void pruebaMenorPrivilegioUsuarios(ConexionBD conexionBD) {
        comprobarPermisoDenegado(
                conexionBD,
                "UPDATE usuarios SET correo = ? WHERE id_usuario = ?",
                ps -> {
                    ps.setString(1, "atacante@correo.com");
                    ps.setInt(2, 1);
                },
                "sv_core_app no debe tener permiso UPDATE en usuarios.");
    }

    private static void pruebaMenorPrivilegioDeleteOrdenes(ConexionBD conexionBD) {
        comprobarPermisoDenegado(
                conexionBD,
                "DELETE FROM ordenes WHERE id_orden = ?",
                ps -> ps.setInt(1, 1),
                "sv_core_app no debe tener permiso DELETE en ordenes.");
    }

    private interface ConfiguradorParametros {
        void aplicar(PreparedStatement ps) throws SQLException;
    }

    private static void comprobarPermisoDenegado(
            ConexionBD conexionBD,
            String sql,
            ConfiguradorParametros parametros,
            String mensajeFallo) {
        try (Connection conn = conexionBD.obtenerConexion();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            parametros.aplicar(ps);
            ps.executeUpdate();
            throw new AssertionError(mensajeFallo);
        } catch (SQLException ex) {
            comprobar(ex.getErrorCode() == 1142,
                    "Se esperaba error MySQL 1142 (permiso denegado), pero se obtuvo "
                    + ex.getErrorCode() + ": " + ex.getMessage());
        }
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) {
            throw new AssertionError(mensaje);
        }
    }
}
