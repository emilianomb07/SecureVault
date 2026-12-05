package securevault.servidor;

import java.sql.SQLException;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.datos.ConexionBD;

public class SecureVaultServidor {

    public static void main(String[] args) {
        System.out.println("[SERVIDOR] Iniciando SecureVault-Servidor...");
        try {
            Configuracion config = Configuracion.cargar();
            ConexionBD conexionBD = ConexionBD.obtenerInstancia(config);
            if (conexionBD.probarConexion()) {
                System.out.println("[SERVIDOR] Conexion a MySQL verificada con usuario '"
                        + config.getBdUsuario() + "'.");
            }
            System.out.println("[SERVIDOR] Configuracion cargada (escucha prevista: "
                    + config.getIpEscucha() + ":" + config.getPuerto() + ").");
        } catch (IllegalStateException | SQLException ex) {
            System.err.println("[SERVIDOR] Error al iniciar: " + ex.getMessage());
        }
    }
}
