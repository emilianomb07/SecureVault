package securevault.servidor.seguridad;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import securevault.servidor.datos.BitacoraDAO;
import securevault.servidor.datos.ConexionBD;
import securevault.servidor.dominio.RegistroBitacora;
import securevault.servidor.dominio.ResultadoAuditoria;

public final class Bitacora {

    private static final Object BLOQUEO = new Object();
    private final BitacoraDAO dao = new BitacoraDAO();

    public <T> T transaccion(ConexionBD bd, Trabajo<T> trabajo) throws SQLException {
        synchronized (BLOQUEO) {
            try (Connection conexion = bd.obtenerConexion()) {
                conexion.setAutoCommit(false);
                try {
                    T resultado = trabajo.ejecutar(conexion);
                    conexion.commit();
                    return resultado;
                } catch (SQLException | RuntimeException ex) {
                    try { conexion.rollback(); } catch (SQLException fallo) { ex.addSuppressed(fallo); }
                    throw ex;
                }
            }
        }
    }

    public void registrar(Connection conexion, Integer usuario, String actor,
            String accion, String resultado, String detalle) throws SQLException {
        registrar(conexion, usuario, actor, accion, "SESION", resultado, detalle);
    }

    public void registrar(Connection conexion, Integer usuario, String actor,
            String accion, String recurso, String resultado, String detalle) throws SQLException {
        String fecha = Instant.now().toString();
        String anterior = dao.ultimoHash(conexion);
        String actual = calcularHash(fecha, usuario, actor, accion, recurso, resultado, detalle, anterior);
        dao.insertar(conexion, fecha, usuario, actor, accion, recurso, resultado, detalle, anterior, actual);
    }

    public static String calcularHash(String fecha, Integer usuario, String actor, String accion,
            String recurso, String resultado, String detalle, String anterior) {
        try {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            try (DataOutputStream salida = new DataOutputStream(buffer)) {
                salida.writeBoolean(usuario != null);
                if (usuario != null) { salida.writeInt(usuario); }
                for (String campo : new String[] {fecha, actor, accion, recurso, resultado, detalle, anterior}) {
                    byte[] texto = campo.getBytes(StandardCharsets.UTF_8);
                    salida.writeInt(texto.length);
                    salida.write(texto);
                }
            }
            return HashContrasena.aHex(MessageDigest.getInstance("SHA-256").digest(buffer.toByteArray()));
        } catch (IOException | GeneralSecurityException ex) {
            throw new IllegalStateException("No se pudo registrar el evento.", ex);
        }
    }

    public static List<ResultadoAuditoria> validar(List<RegistroBitacora> registros) {
        List<ResultadoAuditoria> resultados = new ArrayList<>();
        String anterior = String.format("%064d", 0);
        long idAnterior = 0;
        for (RegistroBitacora r : registros) {
            if (r.getIdEvento() <= idAnterior) { throw new IllegalArgumentException("Los registros deben estar ordenados por ID."); }
            String calculado = calcularHash(r.getFechaEvento(), r.getIdUsuario(), r.getUsernameActor(), r.getAccion(),
                    r.getRecurso(), r.getResultado(), r.getDetalle(), r.getHashAnterior());
            boolean contenidoValido = calculado.equals(r.getHashActual());
            boolean enlaceValido = anterior.equals(r.getHashAnterior());
            String motivo = contenidoValido ? "" : "El contenido o el hash actual no coincide.";
            if (!enlaceValido) {
                motivo += (motivo.isEmpty() ? "" : " ") + "El enlace con el registro anterior no coincide.";
            }
            resultados.add(new ResultadoAuditoria(r, contenidoValido && enlaceValido, motivo));
            anterior = r.getHashActual();
            idAnterior = r.getIdEvento();
        }
        return Collections.unmodifiableList(resultados);
    }

    @FunctionalInterface
    public interface Trabajo<T> {
        T ejecutar(Connection conexion) throws SQLException;
    }
}
