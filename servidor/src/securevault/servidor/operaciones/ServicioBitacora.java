package securevault.servidor.operaciones;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import securevault.servidor.datos.BitacoraDAO;
import securevault.servidor.datos.ConexionBD;
import securevault.servidor.protocolo.DatosBitacora;
import securevault.servidor.dominio.ResultadoAuditoria;
import securevault.servidor.seguridad.Bitacora;

public final class ServicioBitacora {

    private final ConexionBD bd;
    private final BitacoraDAO dao = new BitacoraDAO();
    private final Bitacora bitacora = new Bitacora();

    public ServicioBitacora(ConexionBD bd) { this.bd = bd; }

    public byte[] consultar(int maximoRespuesta) throws SQLException, IOException {
        try (Connection conexion = bd.obtenerConexion()) {
            return DatosBitacora.codificar(dao.listar(conexion), maximoRespuesta);
        }
    }

    public byte[] validar(ServicioSesion.SesionActiva sesion, int maximoRespuesta) throws SQLException, IOException {
        try {
            return bitacora.transaccion(bd, conexion -> {
                List<ResultadoAuditoria> resultados = Bitacora.validar(dao.listar(conexion));
                byte[] datos;
                try { datos = DatosBitacora.codificarAuditoria(resultados, maximoRespuesta); }
                catch (IOException ex) { throw new UncheckedIOException(ex); }
                long invalidos = resultados.stream().filter(r -> !r.esValido()).count();
                try {
                    bitacora.registrar(conexion, sesion.idUsuario, sesion.username, "AUDITORIA_INTEGRIDAD", "BITACORA",
                            invalidos == 0 ? "EXITO" : "ADVERTENCIA", "REVISADOS:" + resultados.size() + ";INVALIDOS:" + invalidos);
                    return datos;
                } catch (SQLException | RuntimeException ex) { Arrays.fill(datos, (byte) 0); throw ex; }
            });
        } catch (UncheckedIOException ex) { throw ex.getCause(); }
    }
}
