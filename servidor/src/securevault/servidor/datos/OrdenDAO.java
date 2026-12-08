package securevault.servidor.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

public final class OrdenDAO {

    private static final String COLUMNAS_ORDEN =
            "o.id_orden, o.id_solicitante, u.username, o.monto_cifrado, o.beneficiario_cifrado, "
            + "o.descripcion, o.fecha_registro, o.firma_solicitante, o.estado, "
            + "o.id_autorizador, o.fecha_resolucion, o.firma_autorizador ";

    public int registrar(
            Connection conexion,
            int idSolicitante,
            String montoCifrado,
            String beneficiarioCifrado,
            String descripcion,
            long fechaRegistro,
            String firmaSolicitante) throws SQLException {
        String sql = "INSERT INTO ordenes "
                + "(id_solicitante, monto_cifrado, beneficiario_cifrado, descripcion, "
                + "fecha_registro, firma_solicitante) VALUES (?, ?, ?, ?, ?, ?)";
        try (PreparedStatement consulta = conexion.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            consulta.setInt(1, idSolicitante);
            consulta.setString(2, montoCifrado);
            consulta.setString(3, beneficiarioCifrado);
            consulta.setString(4, descripcion);
            consulta.setLong(5, fechaRegistro);
            consulta.setString(6, firmaSolicitante);
            consulta.executeUpdate();
            try (ResultSet llaves = consulta.getGeneratedKeys()) {
                if (!llaves.next()) {
                    throw new SQLException("No se obtuvo el identificador de la orden.");
                }
                return llaves.getInt(1);
            }
        }
    }

    public List<OrdenRegistro> listarPendientes(Connection conexion) throws SQLException {
        String sql = "SELECT " + COLUMNAS_ORDEN
                + "FROM ordenes o JOIN usuarios u ON o.id_solicitante = u.id_usuario "
                + "WHERE o.estado = 'PENDIENTE' ORDER BY o.id_orden DESC";
        try (PreparedStatement consulta = conexion.prepareStatement(sql);
             ResultSet r = consulta.executeQuery()) {
            return leerLista(r);
        }
    }

    public List<OrdenRegistro> listarPorSolicitante(Connection conexion, int idSolicitante)
            throws SQLException {
        String sql = "SELECT " + COLUMNAS_ORDEN
                + "FROM ordenes o JOIN usuarios u ON o.id_solicitante = u.id_usuario "
                + "WHERE o.id_solicitante = ? ORDER BY o.id_orden DESC";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setInt(1, idSolicitante);
            try (ResultSet r = consulta.executeQuery()) {
                return leerLista(r);
            }
        }
    }

    public OrdenRegistro buscarPorId(Connection conexion, int idOrden) throws SQLException {
        return buscar(conexion, idOrden, false);
    }

    public OrdenRegistro buscarParaActualizar(Connection conexion, int idOrden) throws SQLException {
        return buscar(conexion, idOrden, true);
    }

    public boolean resolver(
            Connection conexion,
            int idOrden,
            String estadoNuevo,
            int idAutorizador,
            long fechaResolucion,
            String firmaAutorizador) throws SQLException {
        String sql = "UPDATE ordenes SET estado = ?, id_autorizador = ?, fecha_resolucion = ?, "
                + "firma_autorizador = ? WHERE id_orden = ? AND estado = 'PENDIENTE'";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setString(1, estadoNuevo);
            consulta.setInt(2, idAutorizador);
            consulta.setLong(3, fechaResolucion);
            consulta.setString(4, firmaAutorizador);
            consulta.setInt(5, idOrden);
            return consulta.executeUpdate() == 1;
        }
    }

    private OrdenRegistro buscar(Connection conexion, int idOrden, boolean bloquear) throws SQLException {
        String sql = "SELECT " + COLUMNAS_ORDEN
                + "FROM ordenes o JOIN usuarios u ON o.id_solicitante = u.id_usuario "
                + "WHERE o.id_orden = ?" + (bloquear ? " FOR UPDATE OF o" : "");
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setInt(1, idOrden);
            try (ResultSet r = consulta.executeQuery()) {
                return r.next() ? mapear(r) : null;
            }
        }
    }

    private static List<OrdenRegistro> leerLista(ResultSet r) throws SQLException {
        List<OrdenRegistro> lista = new ArrayList<>();
        while (r.next()) {
            lista.add(mapear(r));
        }
        return lista;
    }

    private static OrdenRegistro mapear(ResultSet r) throws SQLException {
        Integer idAutorizador = r.getObject(10) == null ? null : r.getInt(10);
        Long fechaResolucion = r.getObject(11) == null ? null : r.getLong(11);
        return new OrdenRegistro(
                r.getInt(1),
                r.getInt(2),
                r.getString(3),
                r.getString(4),
                r.getString(5),
                r.getString(6),
                r.getLong(7),
                r.getString(8),
                r.getString(9),
                idAutorizador,
                fechaResolucion,
                r.getString(12));
    }

    public static final class OrdenRegistro {
        public final int idOrden;
        public final int idSolicitante;
        public final String solicitanteUsername;
        public final String montoCifrado;
        public final String beneficiarioCifrado;
        public final String descripcion;
        public final long fechaRegistro;
        public final String firmaSolicitante;
        public final String estado;
        public final Integer idAutorizador;
        public final Long fechaResolucion;
        public final String firmaAutorizador;

        private OrdenRegistro(
                int idOrden,
                int idSolicitante,
                String solicitanteUsername,
                String montoCifrado,
                String beneficiarioCifrado,
                String descripcion,
                long fechaRegistro,
                String firmaSolicitante,
                String estado,
                Integer idAutorizador,
                Long fechaResolucion,
                String firmaAutorizador) {
            this.idOrden = idOrden;
            this.idSolicitante = idSolicitante;
            this.solicitanteUsername = solicitanteUsername;
            this.montoCifrado = montoCifrado;
            this.beneficiarioCifrado = beneficiarioCifrado;
            this.descripcion = descripcion;
            this.fechaRegistro = fechaRegistro;
            this.firmaSolicitante = firmaSolicitante;
            this.estado = estado;
            this.idAutorizador = idAutorizador;
            this.fechaResolucion = fechaResolucion;
            this.firmaAutorizador = firmaAutorizador;
        }
    }
}
