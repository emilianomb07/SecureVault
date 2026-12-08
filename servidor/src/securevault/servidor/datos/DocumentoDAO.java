package securevault.servidor.datos;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import securevault.servidor.dominio.DocumentoRespaldo;

public final class DocumentoDAO {

    public void insertar(Connection conexion, int idOrden, DocumentoRespaldo documento) throws SQLException {
        String sql = "INSERT INTO documentos (id_orden, nombre, tipo, tamano, contenido) "
                + "VALUES (?, ?, ?, ?, ?)";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setInt(1, idOrden);
            consulta.setString(2, documento.getNombre());
            consulta.setString(3, documento.getTipo());
            consulta.setInt(4, documento.getTamanoBytes());
            consulta.setBytes(5, documento.getContenido());
            consulta.executeUpdate();
        }
    }

    public List<DocumentoResumen> listarResumenPorOrden(Connection conexion, int idOrden) throws SQLException {
        String sql = "SELECT id_documento, id_orden, nombre, tipo, tamano "
                + "FROM documentos WHERE id_orden = ? ORDER BY id_documento ASC";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setInt(1, idOrden);
            try (ResultSet r = consulta.executeQuery()) {
                List<DocumentoResumen> lista = new ArrayList<>();
                while (r.next()) {
                    lista.add(new DocumentoResumen(
                            r.getInt(1), r.getInt(2), r.getString(3), r.getString(4), r.getInt(5)));
                }
                return lista;
            }
        }
    }

    public DocumentoCompleto buscarPorId(Connection conexion, int idDocumento) throws SQLException {
        String sql = "SELECT id_documento, id_orden, nombre, tipo, tamano, contenido "
                + "FROM documentos WHERE id_documento = ?";
        try (PreparedStatement consulta = conexion.prepareStatement(sql)) {
            consulta.setInt(1, idDocumento);
            try (ResultSet r = consulta.executeQuery()) {
                return r.next() ? new DocumentoCompleto(
                        r.getInt(1), r.getInt(2), r.getString(3), r.getString(4),
                        r.getInt(5), r.getBytes(6)) : null;
            }
        }
    }

    public DocumentoResumen buscarResumenPorId(Connection conexion, int idDocumento) throws SQLException {
        try (PreparedStatement consulta = conexion.prepareStatement(
                "SELECT id_documento, id_orden, nombre, tipo, tamano FROM documentos WHERE id_documento = ?")) {
            consulta.setInt(1, idDocumento);
            try (ResultSet r = consulta.executeQuery()) {
                return r.next() ? new DocumentoResumen(r.getInt(1), r.getInt(2), r.getString(3),
                        r.getString(4), r.getInt(5)) : null;
            }
        }
    }

    public static final class DocumentoResumen {
        public final int idDocumento;
        public final int idOrden;
        public final String nombre;
        public final String tipo;
        public final int tamano;

        private DocumentoResumen(int idDocumento, int idOrden, String nombre, String tipo, int tamano) {
            this.idDocumento = idDocumento;
            this.idOrden = idOrden;
            this.nombre = nombre;
            this.tipo = tipo;
            this.tamano = tamano;
        }
    }

    public static final class DocumentoCompleto {
        public final int idDocumento;
        public final int idOrden;
        public final String nombre;
        public final String tipo;
        public final int tamano;
        public final byte[] contenido;

        private DocumentoCompleto(
                int idDocumento,
                int idOrden,
                String nombre,
                String tipo,
                int tamano,
                byte[] contenido) {
            this.idDocumento = idDocumento;
            this.idOrden = idOrden;
            this.nombre = nombre;
            this.tipo = tipo;
            this.tamano = tamano;
            this.contenido = contenido;
        }
    }
}
