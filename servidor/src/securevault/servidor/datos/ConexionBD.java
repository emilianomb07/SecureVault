package securevault.servidor.datos;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import securevault.servidor.configuracion.Configuracion;

public final class ConexionBD {

    private static final String DRIVER_MYSQL = "com.mysql.cj.jdbc.Driver";

    private static volatile ConexionBD instancia;

    private final Configuracion configuracion;

    private ConexionBD(Configuracion configuracion) {
        this.configuracion = Objects.requireNonNull(
                configuracion, "La configuracion es obligatoria.");
        cargarDriver();
    }

    public static ConexionBD obtenerInstancia() {
        ConexionBD actual = instancia;
        if (actual == null) {
            synchronized (ConexionBD.class) {
                actual = instancia;
                if (actual == null) {
                    actual = new ConexionBD(Configuracion.cargar());
                    instancia = actual;
                }
            }
        }
        return actual;
    }

    public static ConexionBD obtenerInstancia(Configuracion configuracion) {
        Objects.requireNonNull(configuracion, "La configuracion es obligatoria.");
        synchronized (ConexionBD.class) {
            if (instancia == null) {
                instancia = new ConexionBD(configuracion);
            }
            return instancia;
        }
    }

    public Connection obtenerConexion() throws SQLException {
        return DriverManager.getConnection(
                configuracion.getBdUrl(),
                configuracion.getBdUsuario(),
                configuracion.getBdPassword());
    }

    public boolean probarConexion() throws SQLException {
        String sql = "SELECT 1";
        try (Connection conn = obtenerConexion();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            return rs.next() && rs.getInt(1) == 1;
        }
    }

    private static void cargarDriver() {
        try {
            Class.forName(DRIVER_MYSQL);
        } catch (ClassNotFoundException ex) {
            throw new IllegalStateException(
                    "No se encontro el driver JDBC de MySQL (" + DRIVER_MYSQL
                    + "). Verifica servidor/lib/mysql-connector-java-8.0.20.jar.", ex);
        }
    }
}
