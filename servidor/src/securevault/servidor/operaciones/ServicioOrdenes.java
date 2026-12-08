package securevault.servidor.operaciones;

import jakarta.mail.MessagingException;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.correo.EnviadorCorreo;
import securevault.servidor.datos.CodigoDAO;
import securevault.servidor.datos.ConexionBD;
import securevault.servidor.datos.DocumentoDAO;
import securevault.servidor.datos.OrdenDAO;
import securevault.servidor.datos.UsuarioDAO;
import securevault.servidor.dominio.Beneficiario;
import securevault.servidor.dominio.Decision;
import securevault.servidor.dominio.Descripcion;
import securevault.servidor.dominio.DocumentoRespaldo;
import securevault.servidor.dominio.Monto;
import securevault.servidor.dominio.Usuario;
import securevault.servidor.protocolo.Firmas;
import securevault.servidor.protocolo.Llaves;
import securevault.servidor.protocolo.DatosResolucion;
import securevault.servidor.seguridad.Bitacora;
import securevault.servidor.seguridad.CifradoReposo;
import securevault.servidor.seguridad.CodigoVerificacion;
import securevault.servidor.seguridad.HashContrasena;

public final class ServicioOrdenes {

    private static final int MAXIMO_DOCUMENTOS = 5;

    private final Configuracion configuracion;
    private final ConexionBD bd;
    private final EnviadorCorreo correo;
    private final OrdenDAO ordenes = new OrdenDAO();
    private final DocumentoDAO documentos = new DocumentoDAO();
    private final UsuarioDAO usuarios = new UsuarioDAO();
    private final CodigoDAO codigos = new CodigoDAO();
    private final Bitacora bitacora = new Bitacora();

    public ServicioOrdenes(Configuracion configuracion, ConexionBD bd, EnviadorCorreo correo) {
        this.configuracion = configuracion;
        this.bd = bd;
        this.correo = correo;
    }

    public Resultado registrarOrden(
            ServicioSesion.SesionActiva sesion,
            String[] campos) throws SQLException {
        if (campos.length < 7) {
            return Resultado.texto(400, "DATOS_INVALIDOS");
        }
        Monto monto;
        Beneficiario beneficiario;
        Descripcion descripcion;
        long fecha;
        String firma;
        List<DocumentoRespaldo> listaDocs;
        try {
            monto = new Monto(textoCampo(campos[1]));
            beneficiario = new Beneficiario(textoCampo(campos[2]));
            descripcion = new Descripcion(textoCampo(campos[3]));
            fecha = Long.parseLong(textoCampo(campos[4]));
            firma = textoCampo(campos[5]);
            int numDocs = Integer.parseInt(textoCampo(campos[6]));
            if (fecha <= 0 || numDocs < 1 || numDocs > MAXIMO_DOCUMENTOS
                    || campos.length != 7 + numDocs) {
                return Resultado.texto(400, "DATOS_INVALIDOS");
            }
            listaDocs = leerDocumentos(campos, 7, numDocs);
        } catch (IllegalArgumentException ex) {
            return Resultado.texto(400, "DATOS_INVALIDOS");
        }

        PublicKey llaveOperador = cargarLlavePublica(sesion.username);
        if (llaveOperador == null) {
            registrarBitacora(sesion, "REGISTRO_ORDEN", "ORDEN", "RECHAZADO", "LLAVE_PUBLICA_NO_CONFIGURADA");
            return Resultado.texto(400, "FIRMA_INVALIDA");
        }
        byte[] cadena = Firmas.cadenaOrden(
                sesion.username,
                monto.getTextoExacto(),
                beneficiario.getValor(),
                descripcion.getValor(),
                fecha);
        if (!Firmas.verificar(cadena, firma, llaveOperador)) {
            registrarBitacora(sesion, "REGISTRO_ORDEN", "ORDEN", "RECHAZADO", "FIRMA_INVALIDA");
            return Resultado.texto(400, "FIRMA_INVALIDA");
        }

        String montoCifrado;
        String beneficiarioCifrado;
        try (CifradoReposo reposo = crearCifradoReposo()) {
            montoCifrado = reposo.cifrar(monto.getTextoExacto());
            beneficiarioCifrado = reposo.cifrar(beneficiario.getValor());
        }

        int idOrden = bitacora.transaccion(bd, conexion -> {
            int nuevoId = ordenes.registrar(
                    conexion,
                    sesion.idUsuario,
                    montoCifrado,
                    beneficiarioCifrado,
                    descripcion.getValor(),
                    fecha,
                    firma);
            for (DocumentoRespaldo doc : listaDocs) {
                documentos.insertar(conexion, nuevoId, doc);
            }
            bitacora.registrar(conexion, sesion.idUsuario, sesion.username,
                    "REGISTRO_ORDEN", "ORDEN:" + nuevoId, "EXITO", "ORDEN_REGISTRADA");
            return nuevoId;
        });
        return Resultado.texto(200, Integer.toString(idOrden));
    }

    public Resultado consultarOrdenes(ServicioSesion.SesionActiva sesion) throws SQLException {
        List<OrdenDAO.OrdenRegistro> registros;
        try (Connection conexion = bd.obtenerConexion()) {
            registros = "OPERADOR".equals(sesion.rol)
                    ? ordenes.listarPorSolicitante(conexion, sesion.idUsuario)
                    : ordenes.listarPendientes(conexion);
        }
        List<String> campos = new ArrayList<>();
        campos.add(b64(Integer.toString(registros.size())));
        try (CifradoReposo reposo = crearCifradoReposo()) {
            for (OrdenDAO.OrdenRegistro r : registros) {
                String monto = reposo.descifrar(r.montoCifrado);
                String beneficiario = reposo.descifrar(r.beneficiarioCifrado);
                String elemento = unirCampos(
                        Integer.toString(r.idOrden),
                        r.solicitanteUsername,
                        monto,
                        beneficiario,
                        r.estado,
                        Long.toString(r.fechaRegistro));
                campos.add(b64(elemento));
            }
        }
        registrarBitacora(sesion, "CONSULTA_ORDENES", "ORDENES", "EXITO", "LISTA_CONSULTADA");
        return Resultado.bytes(200, String.join("|", campos).getBytes(StandardCharsets.UTF_8));
    }

    public Resultado obtenerDetalle(ServicioSesion.SesionActiva sesion, String[] campos) throws SQLException {
        if (campos.length != 2) {
            return Resultado.texto(400, "DATOS_INVALIDOS");
        }
        int idOrden;
        try {
            idOrden = Integer.parseInt(textoCampo(campos[1]));
            if (idOrden <= 0) {
                return Resultado.texto(400, "DATOS_INVALIDOS");
            }
        } catch (IllegalArgumentException ex) {
            return Resultado.texto(400, "DATOS_INVALIDOS");
        }

        OrdenDAO.OrdenRegistro orden;
        List<DocumentoDAO.DocumentoResumen> docs;
        try (Connection conexion = bd.obtenerConexion()) {
            orden = ordenes.buscarPorId(conexion, idOrden);
            if (orden == null) {
                registrarBitacora(sesion, "CONSULTA_ORDEN", "ORDEN:" + idOrden, "RECHAZADO", "ORDEN_NO_ENCONTRADA");
                return Resultado.texto(404, "ORDEN_NO_ENCONTRADA");
            }
            if ("OPERADOR".equals(sesion.rol) && orden.idSolicitante != sesion.idUsuario) {
                registrarBitacora(sesion, "CONSULTA_ORDEN", "ORDEN:" + idOrden, "RECHAZADO", "ORDEN_NO_AUTORIZADA");
                return Resultado.texto(403, "ORDEN_NO_AUTORIZADA");
            }
            docs = documentos.listarResumenPorOrden(conexion, idOrden);
        }

        String monto;
        String beneficiario;
        try (CifradoReposo reposo = crearCifradoReposo()) {
            monto = reposo.descifrar(orden.montoCifrado);
            beneficiario = reposo.descifrar(orden.beneficiarioCifrado);
        }

        List<String> salida = new ArrayList<>();
        salida.add(b64(Integer.toString(orden.idOrden)));
        salida.add(b64(orden.solicitanteUsername));
        salida.add(b64(monto));
        salida.add(b64(beneficiario));
        salida.add(b64(orden.descripcion));
        salida.add(b64(Long.toString(orden.fechaRegistro)));
        salida.add(b64(orden.estado));
        salida.add(b64(Integer.toString(docs.size())));
        for (DocumentoDAO.DocumentoResumen doc : docs) {
            String elemento = unirCampos(
                    Integer.toString(doc.idDocumento),
                    doc.nombre,
                    doc.tipo,
                    Integer.toString(doc.tamano));
            salida.add(b64(elemento));
        }
        registrarBitacora(sesion, "CONSULTA_ORDEN", "ORDEN:" + idOrden, "EXITO", "DETALLE_CONSULTADO");
        return Resultado.bytes(200, String.join("|", salida).getBytes(StandardCharsets.UTF_8));
    }

    public Resultado obtenerDocumento(ServicioSesion.SesionActiva sesion, String[] campos) throws SQLException {
        if (campos.length != 2) {
            return Resultado.texto(400, "DATOS_INVALIDOS");
        }
        int idDocumento;
        try {
            idDocumento = Integer.parseInt(textoCampo(campos[1]));
            if (idDocumento <= 0) {
                return Resultado.texto(400, "DATOS_INVALIDOS");
            }
        } catch (IllegalArgumentException ex) {
            return Resultado.texto(400, "DATOS_INVALIDOS");
        }

        DocumentoDAO.DocumentoCompleto doc;
        try (Connection conexion = bd.obtenerConexion()) {
            DocumentoDAO.DocumentoResumen resumen = documentos.buscarResumenPorId(conexion, idDocumento);
            if (resumen == null) {
                registrarBitacora(sesion, "CONSULTA_DOCUMENTO", "DOCUMENTO:" + idDocumento, "RECHAZADO", "DOCUMENTO_NO_ENCONTRADO");
                return Resultado.texto(404, "DOCUMENTO_NO_ENCONTRADO");
            }
            OrdenDAO.OrdenRegistro orden = ordenes.buscarPorId(conexion, resumen.idOrden);
            if (orden == null) {
                registrarBitacora(sesion, "CONSULTA_DOCUMENTO", "DOCUMENTO:" + idDocumento, "RECHAZADO", "ORDEN_NO_ENCONTRADA");
                return Resultado.texto(404, "ORDEN_NO_ENCONTRADA");
            }
            if ("OPERADOR".equals(sesion.rol) && orden.idSolicitante != sesion.idUsuario) {
                registrarBitacora(sesion, "CONSULTA_DOCUMENTO", "DOCUMENTO:" + idDocumento,
                        "RECHAZADO", "ORDEN_NO_AUTORIZADA");
                return Resultado.texto(403, "ORDEN_NO_AUTORIZADA");
            }
            doc = documentos.buscarPorId(conexion, idDocumento);
        }
        if (doc == null) {
            registrarBitacora(sesion, "CONSULTA_DOCUMENTO", "DOCUMENTO:" + idDocumento, "RECHAZADO", "DOCUMENTO_NO_ENCONTRADO");
            return Resultado.texto(404, "DOCUMENTO_NO_ENCONTRADO");
        }
        String respuesta = b64(doc.nombre)
                + "|" + b64(doc.tipo)
                + "|" + Base64.getEncoder().encodeToString(doc.contenido);
        registrarBitacora(sesion, "CONSULTA_DOCUMENTO", "DOCUMENTO:" + idDocumento, "EXITO", "DOCUMENTO_CONSULTADO");
        return Resultado.bytes(200, respuesta.getBytes(StandardCharsets.UTF_8));
    }

    public Resultado solicitarCodigoResolucion(
            ServicioSesion.SesionActiva sesion,
            String[] campos) throws SQLException {
        if (campos.length != 3) {
            return Resultado.texto(400, "DATOS_INVALIDOS");
        }
        int idOrden;
        Decision decision;
        try {
            idOrden = Integer.parseInt(textoCampo(campos[1]));
            decision = Decision.desdeTexto(textoCampo(campos[2]));
            if (idOrden <= 0) {
                return Resultado.texto(400, "DATOS_INVALIDOS");
            }
        } catch (IllegalArgumentException ex) {
            return Resultado.texto(400, "DATOS_INVALIDOS");
        }

        OrdenDAO.OrdenRegistro orden;
        Usuario autorizador;
        try (Connection conexion = bd.obtenerConexion()) {
            orden = ordenes.buscarPorId(conexion, idOrden);
            autorizador = usuarios.buscarPorId(conexion, sesion.idUsuario);
        }
        if (orden == null || autorizador == null) {
            registrarBitacora(sesion, "SOLICITUD_RESOLUCION", "ORDEN:" + idOrden, "RECHAZADO", "ORDEN_NO_ENCONTRADA");
            return Resultado.texto(400, "ORDEN_NO_ENCONTRADA");
        }
        if (!"PENDIENTE".equals(orden.estado)) {
            registrarBitacora(sesion, "SOLICITUD_RESOLUCION", "ORDEN:" + idOrden, "RECHAZADO", "ORDEN_YA_RESUELTA");
            return Resultado.texto(400, "ORDEN_YA_RESUELTA");
        }
        if (orden.idSolicitante == sesion.idUsuario) {
            registrarBitacora(sesion, "SOLICITUD_RESOLUCION", "ORDEN:" + idOrden,
                    "RECHAZADO", "AUTOAUTORIZACION_PROHIBIDA");
            return Resultado.texto(403, "AUTOAUTORIZACION_PROHIBIDA");
        }
        if (decision == Decision.AUTORIZAR && !verificarFirmaSolicitante(orden)) {
            registrarBitacora(sesion, "SOLICITUD_RESOLUCION", "ORDEN:" + idOrden,
                    "RECHAZADO", "FIRMA_SOLICITANTE_INVALIDA");
            return Resultado.texto(400, "FIRMA_SOLICITANTE_INVALIDA");
        }

        char[] codigo = CodigoVerificacion.generar();
        byte[] sal = HashContrasena.nuevaSal();
        byte[] hash = null;
        long expiracion = Instant.now().plusSeconds(configuracion.getCodigoMinutos() * 60L).toEpochMilli();
        try {
            hash = HashContrasena.derivar(codigo, sal);
            String hashHex = HashContrasena.aHex(hash);
            String salHex = HashContrasena.aHex(sal);
            int idCodigo = bitacora.transaccion(bd, conexion -> codigos.registrarResolucion(
                    conexion, sesion.idUsuario, idOrden, decision.name(), hashHex, salHex, expiracion));
            try {
                correo.enviar(autorizador.getCorreo(), codigo);
            } catch (MessagingException ex) {
                bitacora.transaccion(bd, conexion -> {
                    codigos.marcarUsado(conexion, idCodigo);
                    bitacora.registrar(conexion, sesion.idUsuario, sesion.username,
                            "ENVIO_MFA_RESOLUCION", "ORDEN:" + idOrden, "ERROR", "CORREO_NO_DISPONIBLE");
                    return null;
                });
                return Resultado.texto(503, "CORREO_NO_DISPONIBLE");
            }
            registrarBitacora(sesion, "ENVIO_MFA_RESOLUCION", "ORDEN:" + idOrden,
                    "EXITO", "CODIGO_ENVIADO");
            return Resultado.texto(202, "CODIGO_ENVIADO");
        } finally {
            Arrays.fill(codigo, '\0');
            Arrays.fill(sal, (byte) 0);
            if (hash != null) {
                Arrays.fill(hash, (byte) 0);
            }
        }
    }

    public Resultado resolverOrden(
            ServicioSesion.SesionActiva sesion,
            DatosResolucion datos) throws SQLException {
        int idOrden = datos.getIdOrden();
        Decision decision = datos.getDecision();
        long fecha = datos.getFecha();
        char[] codigo = datos.getCodigo();
        String firma = datos.getFirma();

        try {
            PublicKey llaveAutorizador = cargarLlavePublica(sesion.username);
            if (llaveAutorizador == null) {
                registrarBitacora(sesion, "RESOLUCION_ORDEN", "ORDEN:" + idOrden,
                        "RECHAZADO", "LLAVE_PUBLICA_NO_CONFIGURADA");
                return Resultado.texto(400, "FIRMA_AUTORIZADOR_INVALIDA");
            }
            byte[] cadenaRes = Firmas.cadenaResolucion(idOrden, sesion.username, decision.name(), fecha);
            if (!Firmas.verificar(cadenaRes, firma, llaveAutorizador)) {
                registrarBitacora(sesion, "RESOLUCION_ORDEN", "ORDEN:" + idOrden,
                        "RECHAZADO", "FIRMA_AUTORIZADOR_INVALIDA");
                return Resultado.texto(400, "FIRMA_AUTORIZADOR_INVALIDA");
            }

            return bitacora.transaccion(bd, conexion -> {
                OrdenDAO.OrdenRegistro orden = ordenes.buscarParaActualizar(conexion, idOrden);
                if (orden == null) {
                    bitacora.registrar(conexion, sesion.idUsuario, sesion.username, "RESOLUCION_ORDEN",
                            "ORDEN:" + idOrden, "RECHAZADO", "ORDEN_NO_ENCONTRADA");
                    return Resultado.texto(400, "ORDEN_NO_ENCONTRADA");
                }
                if (!"PENDIENTE".equals(orden.estado)) {
                    bitacora.registrar(conexion, sesion.idUsuario, sesion.username, "RESOLUCION_ORDEN",
                            "ORDEN:" + idOrden, "RECHAZADO", "ORDEN_YA_RESUELTA");
                    return Resultado.texto(400, "ORDEN_YA_RESUELTA");
                }
                if (orden.idSolicitante == sesion.idUsuario) {
                    bitacora.registrar(conexion, sesion.idUsuario, sesion.username,
                            "RESOLUCION_ORDEN", "ORDEN:" + idOrden, "RECHAZADO", "AUTOAUTORIZACION_PROHIBIDA");
                    return Resultado.texto(403, "AUTOAUTORIZACION_PROHIBIDA");
                }
                if (decision == Decision.AUTORIZAR && !verificarFirmaSolicitante(orden)) {
                    bitacora.registrar(conexion, sesion.idUsuario, sesion.username,
                            "RESOLUCION_ORDEN", "ORDEN:" + idOrden, "RECHAZADO", "FIRMA_SOLICITANTE_INVALIDA");
                    return Resultado.texto(400, "FIRMA_SOLICITANTE_INVALIDA");
                }

                CodigoDAO.RegistroResolucion reg = codigos.buscarUltimaResolucionParaActualizar(
                        conexion, sesion.idUsuario, idOrden, decision.name());
                Resultado errorCodigo = comprobarCodigoResolucion(reg);
                if (errorCodigo != null) {
                    bitacora.registrar(conexion, sesion.idUsuario, sesion.username,
                            "RESOLUCION_ORDEN", "ORDEN:" + idOrden, "RECHAZADO", errorCodigo.texto());
                    return errorCodigo;
                }
                if (!HashContrasena.verificar(codigo, reg.hash, reg.sal)) {
                    codigos.registrarIntento(conexion, reg.idCodigo);
                    boolean agotado = reg.intentos + 1 >= configuracion.getCodigoIntentos();
                    if (agotado) {
                        codigos.marcarUsado(conexion, reg.idCodigo);
                    }
                    String detalle = agotado ? "INTENTOS_AGOTADOS" : "CODIGO_INCORRECTO";
                    bitacora.registrar(conexion, sesion.idUsuario, sesion.username,
                            "RESOLUCION_ORDEN", "ORDEN:" + idOrden, "RECHAZADO", detalle);
                    return Resultado.texto(agotado ? 423 : 422, detalle);
                }

                codigos.marcarUsado(conexion, reg.idCodigo);
                String estadoNuevo = decision.getEstadoResultante();
                if (!ordenes.resolver(conexion, idOrden, estadoNuevo, sesion.idUsuario, fecha, firma)) {
                    bitacora.registrar(conexion, sesion.idUsuario, sesion.username, "RESOLUCION_ORDEN",
                            "ORDEN:" + idOrden, "RECHAZADO", "ORDEN_YA_RESUELTA");
                    return Resultado.texto(400, "ORDEN_YA_RESUELTA");
                }
                bitacora.registrar(conexion, sesion.idUsuario, sesion.username,
                        "RESOLUCION_ORDEN", "ORDEN:" + idOrden, "EXITO", estadoNuevo);
                return Resultado.texto(200, estadoNuevo);
            });
        } finally {
            Arrays.fill(codigo, '\0');
        }
    }

    private boolean verificarFirmaSolicitante(OrdenDAO.OrdenRegistro orden) {
        PublicKey llaveSolicitante = cargarLlavePublica(orden.solicitanteUsername);
        if (llaveSolicitante == null) {
            return false;
        }
        String monto;
        String beneficiario;
        try (CifradoReposo reposo = crearCifradoReposo()) {
            monto = reposo.descifrar(orden.montoCifrado);
            beneficiario = reposo.descifrar(orden.beneficiarioCifrado);
        } catch (SecurityException ex) {
            return false;
        }
        byte[] cadena = Firmas.cadenaOrden(
                orden.solicitanteUsername,
                monto,
                beneficiario,
                orden.descripcion,
                orden.fechaRegistro);
        return Firmas.verificar(cadena, orden.firmaSolicitante, llaveSolicitante);
    }

    private Resultado comprobarCodigoResolucion(CodigoDAO.RegistroResolucion reg) {
        if (reg == null) {
            return Resultado.texto(410, "CODIGO_NO_DISPONIBLE");
        }
        if (reg.intentos >= configuracion.getCodigoIntentos()) {
            return Resultado.texto(423, "INTENTOS_AGOTADOS");
        }
        if (reg.usado) {
            return Resultado.texto(409, "CODIGO_UTILIZADO");
        }
        if (reg.expiracion <= System.currentTimeMillis()) {
            return Resultado.texto(410, "CODIGO_EXPIRADO");
        }
        return null;
    }

    private PublicKey cargarLlavePublica(String username) {
        String base64 = configuracion.getLlavePublicaUsuario(username);
        if (base64 == null || base64.isEmpty() || base64.startsWith("CAMBIAR") || "PENDIENTE".equals(base64)) {
            return null;
        }
        try {
            return Llaves.publicaDesdeBase64(base64);
        } catch (IllegalArgumentException | java.security.GeneralSecurityException ex) {
            return null;
        }
    }

    private CifradoReposo crearCifradoReposo() {
        byte[] llave = configuracion.getAesReposoBytes();
        try {
            return new CifradoReposo(llave);
        } finally {
            Arrays.fill(llave, (byte) 0);
        }
    }

    private void registrarBitacora(
            ServicioSesion.SesionActiva sesion,
            String accion,
            String recurso,
            String resultado,
            String detalle) throws SQLException {
        bitacora.transaccion(bd, conexion -> {
            bitacora.registrar(conexion, sesion.idUsuario, sesion.username,
                    accion, recurso, resultado, detalle);
            return null;
        });
    }

    private static List<DocumentoRespaldo> leerDocumentos(String[] campos, int inicio, int cantidad) {
        List<DocumentoRespaldo> lista = new ArrayList<>(cantidad);
        for (int i = 0; i < cantidad; i++) {
            String elemento = textoCampo(campos[inicio + i]);
            String[] partes = elemento.split("\\|", -1);
            if (partes.length != 3) {
                throw new IllegalArgumentException("Formato de documento invalido.");
            }
            String nombre = textoCampo(partes[0]);
            String tipo = textoCampo(partes[1]);
            byte[] contenido = Base64.getDecoder().decode(partes[2]);
            lista.add(new DocumentoRespaldo(nombre, tipo, contenido));
        }
        return lista;
    }

    private static String textoCampo(String base64) {
        return new String(Base64.getDecoder().decode(base64), StandardCharsets.UTF_8);
    }

    private static String b64(String texto) {
        return Base64.getEncoder().encodeToString(texto.getBytes(StandardCharsets.UTF_8));
    }

    private static String unirCampos(String... valores) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < valores.length; i++) {
            if (i > 0) {
                sb.append('|');
            }
            sb.append(b64(valores[i]));
        }
        return sb.toString();
    }

    public static final class Resultado {
        public final int estado;
        public final byte[] datos;

        private Resultado(int estado, byte[] datos) {
            this.estado = estado;
            this.datos = datos;
        }

        static Resultado texto(int estado, String texto) {
            return new Resultado(estado, texto.getBytes(StandardCharsets.UTF_8));
        }

        static Resultado bytes(int estado, byte[] datos) {
            return new Resultado(estado, datos);
        }

        String texto() {
            return new String(datos, StandardCharsets.UTF_8);
        }
    }
}
