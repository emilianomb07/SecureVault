package securevault.servidor;

import java.sql.SQLException;
import java.io.IOException;
import java.security.GeneralSecurityException;
import securevault.servidor.red.ServidorTCP;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.datos.ConexionBD;

public class SecureVaultServidor {

    public static void main(String[] args) {
        System.out.println("[SERVIDOR] Iniciando SecureVault-Servidor...");
        try {
            Configuracion config = Configuracion.cargar();
            config.validarAutenticacion();
            ConexionBD conexionBD = ConexionBD.obtenerInstancia(config);
            if (conexionBD.probarConexion()) {
                System.out.println("[SERVIDOR] Conexion a MySQL verificada con usuario '"
                        + config.getBdUsuario() + "'.");
            }
            try (ServidorTCP servidor = new ServidorTCP(config)) {
                System.out.println("[SERVIDOR] Escuchando en "
                        + config.getIpEscucha() + ":" + config.getPuerto() + ".");
                servidor.escuchar();
            }
        } catch (IllegalStateException | SQLException | IOException | GeneralSecurityException ex) {
            System.err.println("[SERVIDOR] Error al iniciar: " + ex.getMessage());
        }
    }
}
