package securevault.servidor.operaciones;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import jakarta.mail.MessagingException;
import java.io.InputStream;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.Date;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import securevault.cliente.protocolo.DatosSesion;
import securevault.cliente.protocolo.Mensaje;
import securevault.cliente.protocolo.DatosOrdenes;
import securevault.cliente.protocolo.Firmas;
import securevault.cliente.modelo.pojo.Decision;
import securevault.cliente.modelo.pojo.Sesion;
import securevault.cliente.modelo.servicio.ErrorOrdenException;
import securevault.cliente.modelo.servicio.ServicioBitacora;
import securevault.cliente.modelo.servicio.ErrorBitacoraException;
import securevault.cliente.modelo.pojo.RegistroBitacora;
import securevault.cliente.modelo.pojo.ResultadoAuditoria;
import securevault.cliente.seguridad.SecretoTemporal;
import securevault.servidor.protocolo.DatosResolucion;
import securevault.cliente.red.ConexionProxy;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.correo.EnviadorCorreo;
import securevault.servidor.datos.ConexionBD;
import securevault.servidor.red.ServidorTCP;
import securevault.servidor.seguridad.Bitacora;
import securevault.servidor.seguridad.HashContrasena;
import securevault.servidor.seguridad.JwtUtil;

public final class AutenticacionTest {

    private static int pruebas;

    private AutenticacionTest() {
    }

    public static void main(String[] args) throws Exception {
        String ruta = System.getProperty("securevault.pruebas.config");
        if (ruta == null) { throw new IllegalStateException("Falta -Dsecurevault.pruebas.config."); }
        Properties configuracionPrueba = new Properties();
        try (InputStream entrada = Files.newInputStream(Paths.get(ruta))) { configuracionPrueba.load(entrada); }
        for (String nombre : new String[] {"smtp.keystore", "smtp.keystore.password"}) {
            if (configuracionPrueba.getProperty(nombre, "").isEmpty()) {
                throw new IllegalStateException("Falta la propiedad de pruebas: " + nombre);
            }
        }
        System.setProperty("javax.net.ssl.trustStore", configuracionPrueba.getProperty("smtp.keystore"));
        System.setProperty("javax.net.ssl.trustStorePassword", configuracionPrueba.getProperty("smtp.keystore.password"));
        try (Entorno e = new Entorno(Paths.get(ruta))) {
            probarCorreoTLS(e);
            probarCredenciales(e);
            probarConsultaBitacora(e);
            probarFlujoCompleto(e);
            probarIntentos(e);
            probarExpiracion(e);
            probarDesafios(e);
            probarConcurrencia(e);
            probarFalloCorreo(e);
            probarRegistroOrden(e);
            probarConsultaOrdenes(e);
            probarResolucionOrdenes(e);
            probarDatosInvalidos(e);
            probarBitacora(e);
            probarFalloBitacora(e);
            probarSesionClienteYCierre(e);
            probarRollbackCierre(e);
        }
        System.out.println("Pruebas de autenticacion superadas: " + pruebas + ".");
    }

    private static void probarCorreoTLS(Entorno e) throws Exception {
        try (SmtpTLS receptor = new SmtpTLS(e)) {
            e.correo.smtpReal = true;
            try {
                String desafio = e.nuevoDesafio();
                try (Mensaje r = e.verificar(desafio, e.correo.codigo.clone())) {
                    comprobar(r.getEstado() == 200, "No se completo MFA con envio SMTP real por TLS.");
                }
                comprobar(receptor.cuerpo.get() != null && receptor.cuerpo.get().contains(
                        "Tu codigo de verificacion es: " + new String(e.correo.codigo)),
                        "El correo no contiene el codigo enviado.");
            } finally { e.correo.smtpReal = false; }
        }
    }

    private static void probarCredenciales(Entorno e) throws Exception {
        int envios = e.correo.envios;
        try (Mensaje r = e.iniciar(e.username, "incorrecta".toCharArray())) {
            comprobar(r.getEstado() == 401 && e.texto(r).equals("CREDENCIALES_INVALIDAS"),
                    "Se acepto una contrasena incorrecta.");
        }
        try (Mensaje r = e.iniciar("no_existe", e.contrasena.clone())) {
            comprobar(r.getEstado() == 401 && e.texto(r).equals("CREDENCIALES_INVALIDAS"),
                    "La respuesta permite enumerar usuarios.");
        }
        try (Mensaje r = e.iniciar("' OR '1'='1", e.contrasena.clone())) {
            comprobar(r.getEstado() == 401, "La consulta no resistio la entrada SQL.");
        }
        comprobar(e.correo.envios == envios, "Se envio correo sin validar la contrasena.");
        byte[] sal = HashContrasena.nuevaSal();
        byte[] derivado = HashContrasena.derivar(e.contrasena, sal);
        comprobar(derivado.length == 32 && sal.length == 16, "El hash no cabe en el esquema existente.");
        comprobar(!HashContrasena.verificar(e.contrasena, "CAMBIAR_HASH_PBKDF2", "CAMBIAR_SALT"),
                "Se aceptaron credenciales provisionales.");
        Arrays.fill(sal, (byte) 0);
        Arrays.fill(derivado, (byte) 0);
    }

    private static void probarConsultaBitacora(Entorno e) throws Exception {
        securevault.cliente.configuracion.Configuracion config = securevault.cliente.configuracion.Configuracion.cargar(
                e.temporal.resolve("cliente.properties.local"));
        securevault.cliente.modelo.servicio.ServicioSesion acceso = new securevault.cliente.modelo.servicio.ServicioSesion(config);
        ServicioBitacora cliente = new ServicioBitacora(config);
        for (int rol = 1; rol <= 2; rol++) {
            cambiarRol(e, rol);
            String referencia = acceso.iniciar(e.username, new SecretoTemporal(e.contrasena));
            try (Sesion sesion = acceso.verificar(referencia, new SecretoTemporal(e.correo.codigo))) {
                try { cliente.consultar(sesion.getToken()); throw new AssertionError("Un rol ajeno consulto la bitacora."); }
                catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 403, "No se comprobo el rol en el servidor."); }
                comprobarUltimoEvento(e, e.idUsuario, e.username, "ACCESO_RECHAZADO", "OPERACION:CONSULTAR_BITACORA", "RECHAZADO", "ROL_NO_AUTORIZADO");
                try { cliente.validar(sesion.getToken()); throw new AssertionError("Un rol ajeno ejecuto auditoria."); }
                catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 403, "No se comprobo el rol al validar."); }
                comprobarUltimoEvento(e, e.idUsuario, e.username, "ACCESO_RECHAZADO", "OPERACION:VALIDAR_BITACORA", "RECHAZADO", "ROL_NO_AUTORIZADO");
                acceso.cerrar(sesion.getToken());
            }
        }
        cambiarRol(e, 3);
        String referencia = acceso.iniciar(e.username, new SecretoTemporal(e.contrasena));
        try (Sesion auditor = acceso.verificar(referencia, new SecretoTemporal(e.correo.codigo))) {
            Bitacora bitacora = new Bitacora();
            ConexionBD bd = ConexionBD.obtenerInstancia(e.configuracion);
            bitacora.transaccion(bd, c -> {
                bitacora.registrar(c, null, "Usuario | á", "PRUEBA_CONSULTA", "ORDEN:42", "ERROR", "Detalle | completo\nSegunda línea");
                return null;
            });
            java.util.List<RegistroBitacora> registros = cliente.consultar(auditor.getToken());
            comprobarUltimoEvento(e, e.idUsuario, e.username, "CONSULTA_BITACORA", "BITACORA", "EXITO", "REGISTROS:" + registros.size());
            int leidos = 0;
            long ultimo = 0;
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement(
                    "SELECT * FROM bitacora_seguridad WHERE id_evento<=? ORDER BY id_evento ASC")) {
                q.setLong(1, registros.get(registros.size() - 1).getIdEvento());
                try (ResultSet r = q.executeQuery()) {
                    while (r.next()) {
                        RegistroBitacora registro = registros.get(leidos++);
                        int usuario = r.getInt("id_usuario");
                        Integer idUsuario = r.wasNull() ? null : usuario;
                        if (registro.getIdEvento() <= ultimo || registro.getIdEvento() != r.getLong("id_evento")
                                || !java.util.Objects.equals(registro.getIdUsuario(), idUsuario)
                                || !registro.getFechaEvento().equals(r.getString("fecha_evento"))
                                || !registro.getUsernameActor().equals(r.getString("username_actor"))
                                || !registro.getAccion().equals(r.getString("accion"))
                                || !registro.getRecurso().equals(r.getString("recurso"))
                                || !registro.getResultado().equals(r.getString("resultado"))
                                || !registro.getDetalle().equals(r.getString("detalle"))
                                || !registro.getHashAnterior().equals(r.getString("hash_anterior"))
                                || !registro.getHashActual().equals(r.getString("hash_actual"))) {
                            throw new AssertionError("La consulta no coincide con todos los datos almacenados.");
                        }
                        ultimo = registro.getIdEvento();
                    }
                }
            }
            comprobar(leidos == registros.size() && leidos > 0, "La consulta omitio registros.");
            comprobar(cliente.consultar(auditor.getToken()).size() == leidos + 1, "La consulta no incluyo el evento de la consulta anterior.");
            RegistroBitacora prueba = registros.get(registros.size() - 1);
            comprobar(prueba.getIdUsuario() == null && prueba.getUsernameActor().equals("Usuario | á")
                    && prueba.getDetalle().equals("Detalle | completo\nSegunda línea"), "Se perdieron valores nulos o caracteres especiales.");
            probarTrazabilidadRechazos(e, cliente, auditor);
            probarAuditoriaBitacora(e, cliente, auditor, cliente.consultar(auditor.getToken()));
            registros = cliente.consultar(auditor.getToken());
            leidos = registros.size();
            for (byte[] datos : new byte[][] {new byte[0], "%%%".getBytes(StandardCharsets.US_ASCII),
                    "YQ==|Yg==".getBytes(StandardCharsets.US_ASCII)}) {
                try (Mensaje respuesta = e.enviar("CONSULTAR_BITACORA", datos.clone())) {
                    comprobar(respuesta.getEstado() == 400, "El servidor acepto campos inesperados en la consulta.");
                }
                try (Mensaje respuesta = e.enviar("VALIDAR_BITACORA", datos.clone())) {
                    comprobar(respuesta.getEstado() == 400, "El servidor acepto campos inesperados en la auditoria.");
                }
            }
            leidos = (int) contarEventos(e);
            final long ultimoAnterior = ultimoIdEvento(e);
            try {
                String detalle = String.join("", java.util.Collections.nCopies(500, "á"));
                bitacora.transaccion(bd, c -> {
                    for (int i = 0; i < 60; i++) {
                        bitacora.registrar(c, null, "prueba_tamano", "PRUEBA_TAMANO", "BITACORA", "EXITO", detalle);
                    }
                    return null;
                });
                long eventosConsulta = contarEventos(e);
                try { cliente.consultar(auditor.getToken()); throw new AssertionError("Se devolvio una bitacora excesiva o parcial."); }
                catch (ErrorBitacoraException ex) {
                    comprobar(ex.getEstado() == 413 && ex.getCodigo().equals("BITACORA_DEMASIADO_GRANDE"),
                            "No se informo el exceso del paquete completo.");
                }
                comprobar(contarEventos(e) == eventosConsulta, "Una consulta excesiva registro un exito.");
                long eventosAntes = contarEventos(e);
                try { cliente.validar(auditor.getToken()); throw new AssertionError("Se permitio una auditoria excesiva o parcial."); }
                catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 413, "No se informo el exceso en auditoria."); }
                comprobar(contarEventos(e) == eventosAntes, "Una auditoria sin respuesta completa registro un exito.");
            } finally {
                try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement("DELETE FROM bitacora_seguridad WHERE id_evento>?")) {
                    q.setLong(1, ultimoAnterior); q.executeUpdate();
                }
            }
            comprobar(cliente.consultar(auditor.getToken()).size() == leidos, "El exceso de tamano impidio volver a consultar.");
            try (Connection c = e.admin(); Statement q = c.createStatement()) {
                q.execute("REVOKE SELECT ON securevault_pruebas.bitacora_seguridad FROM 'sv_mfa_pruebas'@'localhost'");
            }
            try {
                try { cliente.consultar(auditor.getToken()); throw new AssertionError("Se oculto el fallo de acceso a la BD."); }
                catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 503, "El fallo de consulta no produjo 503."); }
                try { cliente.validar(auditor.getToken()); throw new AssertionError("Se oculto el fallo de lectura en la auditoria."); }
                catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 503, "El fallo de lectura al validar no produjo 503."); }
            } finally {
                try (Connection c = e.admin(); Statement q = c.createStatement()) {
                    q.execute("GRANT SELECT ON securevault_pruebas.bitacora_seguridad TO 'sv_mfa_pruebas'@'localhost'");
                }
            }
            acceso.cerrar(auditor.getToken());
            try { cliente.consultar(auditor.getToken()); throw new AssertionError("Se consulto con un token revocado."); }
            catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 401, "No se rechazo la sesion revocada."); }
            comprobarUltimoEvento(e, null, "DESCONOCIDO", "ACCESO_RECHAZADO", "OPERACION:CONSULTAR_BITACORA", "RECHAZADO", "TOKEN_REVOCADO");
            try { cliente.validar(auditor.getToken()); throw new AssertionError("Se valido con un token revocado."); }
            catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 401, "La auditoria acepto una sesion revocada."); }
            comprobarUltimoEvento(e, null, "DESCONOCIDO", "ACCESO_RECHAZADO", "OPERACION:VALIDAR_BITACORA", "RECHAZADO", "TOKEN_REVOCADO");
        } finally { cambiarRol(e, 1); }
    }

    private static void probarAuditoriaBitacora(Entorno e, ServicioBitacora cliente, Sesion auditor,
            java.util.List<RegistroBitacora> originales) throws Exception {
        java.util.List<ResultadoAuditoria> integra = cliente.validar(auditor.getToken());
        comprobar(integra.size() == originales.size() + 1 && integra.stream().allMatch(ResultadoAuditoria::esValido),
                "No se valido la cadena real completa.");
        java.util.List<RegistroBitacora> despues = cliente.consultar(auditor.getToken());
        RegistroBitacora ejecucion = despues.get(despues.size() - 1);
        comprobar(despues.size() == integra.size() + 1 && ejecucion.getAccion().equals("AUDITORIA_INTEGRIDAD")
                && ejecucion.getIdUsuario() == e.idUsuario && ejecucion.getUsernameActor().equals(e.username)
                && ejecucion.getDetalle().equals("REVISADOS:" + integra.size() + ";INVALIDOS:0"),
                "La ejecucion no quedo registrada despues de los datos revisados.");
        RegistroBitacora original = originales.get(1);
        long siguiente = originales.get(2).getIdEvento();
        try {
            cambiarEvento(e, original.getIdEvento(), "Contenido alterado de prueba", original.getHashAnterior(), original.getHashActual());
            java.util.List<ResultadoAuditoria> contenido = cliente.validar(auditor.getToken());
            ResultadoAuditoria alterado = contenido.stream().filter(r -> r.getRegistro().getIdEvento() == original.getIdEvento()).findFirst().get();
            comprobar(!alterado.esValido() && alterado.getMotivo().contains("contenido")
                    && alterado.getRegistro().getDetalle().equals("Contenido alterado de prueba"),
                    "No se identifico el contenido alterado en la BD.");
            comprobar(contenido.stream().filter(r -> r.getRegistro().getIdEvento() == siguiente).findFirst().get().esValido(),
                    "Se invalidaron registros sin ruptura del enlace guardado.");
            comprobar(cliente.consultar(auditor.getToken()).stream().filter(r -> r.getIdEvento() == original.getIdEvento())
                    .findFirst().get().getDetalle().equals("Contenido alterado de prueba"), "La auditoria reparo datos sin autorizacion.");

            String hashAlterado = String.join("", java.util.Collections.nCopies(64, "a"));
            cambiarEvento(e, original.getIdEvento(), original.getDetalle(), original.getHashAnterior(), hashAlterado);
            java.util.List<ResultadoAuditoria> hash = cliente.validar(auditor.getToken());
            comprobar(!hash.stream().filter(r -> r.getRegistro().getIdEvento() == original.getIdEvento()).findFirst().get().esValido()
                    && hash.stream().filter(r -> r.getRegistro().getIdEvento() == siguiente).findFirst().get().getMotivo().contains("enlace"),
                    "No se detecto el hash alterado y la ruptura siguiente en la BD.");

            String detalle = "Alterado con hash recalculado";
            String recalculado = Bitacora.calcularHash(original.getFechaEvento(), original.getIdUsuario(), original.getUsernameActor(),
                    original.getAccion(), original.getRecurso(), original.getResultado(), detalle, original.getHashAnterior());
            cambiarEvento(e, original.getIdEvento(), detalle, original.getHashAnterior(), recalculado);
            java.util.List<ResultadoAuditoria> ruptura = cliente.validar(auditor.getToken());
            comprobar(ruptura.stream().filter(r -> r.getRegistro().getIdEvento() == original.getIdEvento()).findFirst().get().esValido()
                    && !ruptura.stream().filter(r -> r.getRegistro().getIdEvento() == siguiente).findFirst().get().esValido(),
                    "El hash recalculado oculto la ruptura del enlace siguiente.");
        } finally {
            cambiarEvento(e, original.getIdEvento(), original.getDetalle(), original.getHashAnterior(), original.getHashActual());
        }
        long eventosAntes = contarEventos(e);
        try (Connection c = e.admin(); Statement q = c.createStatement()) {
            q.execute("REVOKE INSERT ON securevault_pruebas.bitacora_seguridad FROM 'sv_mfa_pruebas'@'localhost'");
        }
        try {
            try { cliente.consultar(auditor.getToken()); throw new AssertionError("Se confirmo una consulta sin registrar su ejecucion."); }
            catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 503, "El fallo al registrar consulta no produjo 503."); }
            try { cliente.validar(auditor.getToken()); throw new AssertionError("Se confirmo una auditoria sin registrar su ejecucion."); }
            catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 503, "El fallo al registrar auditoria no produjo 503."); }
            comprobar(contarEventos(e) == eventosAntes, "El fallo no revirtio la transaccion de auditoria.");
        } finally {
            try (Connection c = e.admin(); Statement q = c.createStatement()) {
                q.execute("GRANT INSERT ON securevault_pruebas.bitacora_seguridad TO 'sv_mfa_pruebas'@'localhost'");
            }
        }
        comprobar(cliente.validar(auditor.getToken()).stream().allMatch(ResultadoAuditoria::esValido),
                "No se recupero la auditoria tras restaurar los datos de prueba.");

        ServicioSesion.SesionActiva sesion = e.servicio.validarAcceso(auditor.getToken());
        securevault.servidor.operaciones.ServicioBitacora servicio = new securevault.servidor.operaciones.ServicioBitacora(
                ConexionBD.obtenerInstancia(e.configuracion));
        ExecutorService hilos = Executors.newFixedThreadPool(2);
        try {
            Future<byte[]> a = hilos.submit(() -> servicio.validar(sesion, 65536));
            Future<byte[]> b = hilos.submit(() -> servicio.validar(sesion, 65536));
            byte[] ra = a.get(); byte[] rb = b.get();
            try {
                java.util.List<ResultadoAuditoria> primera = securevault.cliente.protocolo.DatosBitacora.leerAuditoria(ra);
                java.util.List<ResultadoAuditoria> segunda = securevault.cliente.protocolo.DatosBitacora.leerAuditoria(rb);
                comprobar(Math.abs(primera.size() - segunda.size()) == 1 && primera.stream().allMatch(ResultadoAuditoria::esValido)
                        && segunda.stream().allMatch(ResultadoAuditoria::esValido), "Las auditorias concurrentes mezclaron registros o rompieron la cadena.");
            } finally { Arrays.fill(ra, (byte) 0); Arrays.fill(rb, (byte) 0); }
        } finally { hilos.shutdownNow(); }
    }

    private static void probarTrazabilidadRechazos(Entorno e, ServicioBitacora cliente, Sesion auditor) throws Exception {
        String suplantado = "IDENTIDAD_NO_VERIFICADA";
        String falso = JWT.create().withIssuer("SecureVault").withAudience("securevault-acceso")
                .withSubject(Integer.toString(e.idUsuario)).withJWTId(UUID.randomUUID().toString())
                .withClaim("tipo", "ACCESO").withClaim("username", suplantado).withClaim("rol", "AUDITOR")
                .withIssuedAt(new Date()).withExpiresAt(Date.from(Instant.now().plusSeconds(120)))
                .sign(Algorithm.HMAC256(new byte[32]));
        String vencido = JWT.create().withIssuer("SecureVault").withAudience("securevault-acceso")
                .withSubject(Integer.toString(e.idUsuario)).withJWTId(UUID.randomUUID().toString())
                .withClaim("tipo", "ACCESO").withClaim("username", e.username).withClaim("rol", "AUDITOR")
                .withIssuedAt(Date.from(Instant.now().minusSeconds(120)))
                .withExpiresAt(Date.from(Instant.now().minusSeconds(60))).sign(Algorithm.HMAC256(e.secretoJwt));
        for (String operacion : new String[] {"CONSULTAR_BITACORA", "VALIDAR_BITACORA", "CONSULTAR_ORDENES", "RESOLVER_ORDEN"}) {
            byte[] contenido = operacion.equals("RESOLVER_ORDEN")
                    ? DatosOrdenes.codificarResolucion(falso, 1, Decision.AUTORIZAR, System.currentTimeMillis(), "012345".toCharArray(), "firma")
                    : DatosOrdenes.codificarConsulta(falso);
            long antes = contarEventos(e);
            try (Mensaje respuesta = e.enviar(operacion, contenido)) {
                comprobar(respuesta.getEstado() == 401, "Un token falsificado no fue rechazado.");
            }
            comprobar(contarEventos(e) == antes + 1, "El rechazo no produjo exactamente un evento.");
            comprobarUltimoEvento(e, null, "DESCONOCIDO", "ACCESO_RECHAZADO", "OPERACION:" + operacion, "RECHAZADO", "TOKEN_INVALIDO");
        }
        try { cliente.consultar(vencido); throw new AssertionError("Se acepto un token vencido."); }
        catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 401, "El token vencido produjo un error inesperado."); }
        comprobarUltimoEvento(e, null, "DESCONOCIDO", "ACCESO_RECHAZADO", "OPERACION:CONSULTAR_BITACORA", "RECHAZADO", "TOKEN_EXPIRADO");
        for (String sensible : new String[] {auditor.getToken(), falso, vencido, suplantado}) {
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement(
                    "SELECT COUNT(*) FROM bitacora_seguridad WHERE LOCATE(?, CONCAT_WS('|', username_actor, accion, recurso, resultado, detalle))>0")) {
                q.setString(1, sensible);
                try (ResultSet r = q.executeQuery()) { r.next(); comprobar(r.getInt(1) == 0, "Se registro un token o una identidad no verificada."); }
            }
        }
        long antes = contarEventos(e);
        try (Connection c = e.admin(); Statement q = c.createStatement()) {
            q.execute("REVOKE INSERT ON securevault_pruebas.bitacora_seguridad FROM 'sv_mfa_pruebas'@'localhost'");
        }
        try {
            try { cliente.consultar(falso); throw new AssertionError("Se oculto el fallo de registro del rechazo."); }
            catch (ErrorBitacoraException ex) { comprobar(ex.getEstado() == 503, "El fallo de registro no produjo 503."); }
            try {
                new securevault.cliente.modelo.servicio.ServicioOrdenes(securevault.cliente.configuracion.Configuracion.cargar(
                        e.temporal.resolve("cliente.properties.local"))).consultar(auditor.getToken());
                throw new AssertionError("Un permiso denegado con bitacora indisponible permitio consultar ordenes.");
            } catch (ErrorOrdenException ex) { comprobar(ex.getEstado() == 503, "El rechazo de rol sin bitacora no produjo 503."); }
            comprobar(contarEventos(e) == antes, "El fallo al registrar rechazo dejo eventos parciales.");
        } finally {
            try (Connection c = e.admin(); Statement q = c.createStatement()) {
                q.execute("GRANT INSERT ON securevault_pruebas.bitacora_seguridad TO 'sv_mfa_pruebas'@'localhost'");
            }
        }
    }

    private static void probarDatosInvalidos(Entorno e) throws Exception {
        for (String operacion : new String[] {"INICIAR_SESION", "VERIFICAR_MFA", "CERRAR_SESION", "REGISTRAR_ORDEN",
                "CONSULTAR_ORDENES", "OBTENER_DETALLE", "OBTENER_DOCUMENTO", "SOLICITAR_CODIGO_RESOLUCION",
                "RESOLVER_ORDEN", "CONSULTAR_BITACORA", "VALIDAR_BITACORA"}) {
            comprobarDatosInvalidos(e, operacion, new byte[0], null, "DESCONOCIDO");
            comprobarDatosInvalidos(e, operacion, new byte[] {(byte) 0xc3, 0x28}, null, "DESCONOCIDO");
        }
        comprobarDatosInvalidos(e, "CERRAR_SESION", new byte[5000], null, "DESCONOCIDO");
        securevault.cliente.configuracion.Configuracion config = securevault.cliente.configuracion.Configuracion.cargar(
                e.temporal.resolve("cliente.properties.local"));
        securevault.cliente.modelo.servicio.ServicioSesion acceso = new securevault.cliente.modelo.servicio.ServicioSesion(config);
        String referencia = acceso.iniciar(e.username, new SecretoTemporal(e.contrasena));
        Sesion operador = acceso.verificar(referencia, new SecretoTemporal(e.correo.codigo));
        referencia = acceso.iniciar(e.usernameAutorizador, new SecretoTemporal(e.contrasena));
        Sesion autorizador = acceso.verificar(referencia, new SecretoTemporal(e.correo.codigo));
        String datoReservado = "DATO_SENSIBLE_DE_PRUEBA";
        String fecha = Long.toString(System.currentTimeMillis());
        String documento = new String(camposCodificados("respaldo.pdf", "pdf", "%PDF-1.4"), StandardCharsets.US_ASCII);
        try {
            comprobarDatosInvalidos(e, "REGISTRAR_ORDEN", DatosOrdenes.codificarConsulta(operador.getToken()), e.idUsuario, e.username);
            comprobarDatosInvalidos(e, "REGISTRAR_ORDEN", camposCodificados(operador.getToken(), "-1", datoReservado,
                    datoReservado, fecha, "AAAA", "1", documento), e.idUsuario, e.username);
            String documentoInvalido = new String(camposCodificados("archivo.exe", "exe", "%PDF-1.4"), StandardCharsets.US_ASCII);
            comprobarDatosInvalidos(e, "REGISTRAR_ORDEN", camposCodificados(operador.getToken(), "1.00", datoReservado,
                    datoReservado, fecha, "AAAA", "1", documentoInvalido), e.idUsuario, e.username);
            comprobarDatosInvalidos(e, "CONSULTAR_ORDENES", camposCodificados(operador.getToken(), "extra"), e.idUsuario, e.username);
            comprobarDatosInvalidos(e, "OBTENER_DETALLE", camposCodificados(operador.getToken(), "0"), e.idUsuario, e.username);
            comprobarDatosInvalidos(e, "OBTENER_DOCUMENTO", camposCodificados(operador.getToken(), "%%%"), e.idUsuario, e.username);
            comprobarDatosInvalidos(e, "SOLICITAR_CODIGO_RESOLUCION", camposCodificados(autorizador.getToken(), "0", "AUTORIZAR"),
                    e.idAutorizador, e.usernameAutorizador);
            comprobarDatosInvalidos(e, "SOLICITAR_CODIGO_RESOLUCION", camposCodificados(autorizador.getToken(), "1", "OTRA"),
                    e.idAutorizador, e.usernameAutorizador);
            comprobarDatosInvalidos(e, "RESOLVER_ORDEN", camposCodificados(autorizador.getToken(), "1", "AUTORIZAR", fecha, "12a456", "AAAA"),
                    null, "DESCONOCIDO");

            long antes = contarEventos(e);
            try (Mensaje r = e.enviar("REGISTRAR_ORDEN", camposCodificados(operador.getToken(), "1.00", datoReservado,
                    datoReservado, fecha, "AAAA", "1", documento))) {
                comprobar(r.getEstado() == 400 && e.texto(r).equals("FIRMA_INVALIDA"), "La firma invalida no conservo su rechazo especifico.");
            }
            comprobar(contarEventos(e) == antes + 1, "Se duplico el evento de firma invalida.");
            comprobarUltimoEvento(e, e.idUsuario, e.username, "REGISTRO_ORDEN", "ORDEN", "RECHAZADO", "FIRMA_INVALIDA");
            try (Mensaje r = e.enviar("OBTENER_DETALLE", DatosOrdenes.codificarIdentificador(operador.getToken(), Integer.MAX_VALUE))) {
                comprobar(r.getEstado() == 404, "La orden inexistente produjo un estado inesperado.");
            }
            comprobarUltimoEvento(e, e.idUsuario, e.username, "CONSULTA_ORDEN", "ORDEN:" + Integer.MAX_VALUE, "RECHAZADO", "ORDEN_NO_ENCONTRADA");
            try (Mensaje r = e.enviar("OBTENER_DOCUMENTO", DatosOrdenes.codificarIdentificador(operador.getToken(), Integer.MAX_VALUE))) {
                comprobar(r.getEstado() == 404, "El documento inexistente produjo un estado inesperado.");
            }
            comprobarUltimoEvento(e, e.idUsuario, e.username, "CONSULTA_DOCUMENTO", "DOCUMENTO:" + Integer.MAX_VALUE, "RECHAZADO", "DOCUMENTO_NO_ENCONTRADO");
            try (Mensaje r = e.enviar("SOLICITAR_CODIGO_RESOLUCION", DatosOrdenes.codificarSolicitudResolucion(
                    autorizador.getToken(), Integer.MAX_VALUE, Decision.AUTORIZAR))) {
                comprobar(r.getEstado() == 400, "La solicitud de codigo para orden inexistente produjo un estado inesperado.");
            }
            comprobarUltimoEvento(e, e.idAutorizador, e.usernameAutorizador, "SOLICITUD_RESOLUCION", "ORDEN:" + Integer.MAX_VALUE,
                    "RECHAZADO", "ORDEN_NO_ENCONTRADA");
            for (String sensible : new String[] {operador.getToken(), autorizador.getToken(), datoReservado, documentoInvalido}) {
                try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement(
                        "SELECT COUNT(*) FROM bitacora_seguridad WHERE LOCATE(?, CONCAT_WS('|', username_actor, accion, recurso, resultado, detalle))>0")) {
                    q.setString(1, sensible);
                    try (ResultSet r = q.executeQuery()) { r.next(); comprobar(r.getInt(1) == 0, "Se guardo contenido recibido en un rechazo por datos invalidos."); }
                }
            }
            antes = contarEventos(e);
            try (Connection c = e.admin(); Statement q = c.createStatement()) {
                q.execute("REVOKE INSERT ON securevault_pruebas.bitacora_seguridad FROM 'sv_mfa_pruebas'@'localhost'");
            }
            try {
                try (Mensaje r = e.enviar("INICIAR_SESION", new byte[0])) {
                    comprobar(r.getEstado() == 503, "Se oculto el fallo de registro de una solicitud mal formada.");
                }
                try (Mensaje r = e.enviar("OBTENER_DETALLE", camposCodificados(operador.getToken(), "0"))) {
                    comprobar(r.getEstado() == 503, "Se oculto el fallo de registro de datos invalidos con sesion.");
                }
                comprobar(contarEventos(e) == antes, "El fallo de registro dejo eventos parciales.");
            } finally {
                try (Connection c = e.admin(); Statement q = c.createStatement()) {
                    q.execute("GRANT INSERT ON securevault_pruebas.bitacora_seguridad TO 'sv_mfa_pruebas'@'localhost'");
                }
            }
        } finally {
            acceso.cerrar(operador.getToken()); acceso.cerrar(autorizador.getToken());
            operador.close(); autorizador.close();
        }
    }

    private static void comprobarDatosInvalidos(Entorno e, String operacion, byte[] contenido, Integer usuario, String actor) throws Exception {
        long antes = contarEventos(e);
        try (Mensaje r = e.enviar(operacion, contenido)) {
            comprobar(r.getEstado() == 400 && e.texto(r).equals("DATOS_INVALIDOS"), "No se rechazo el cuerpo invalido en " + operacion);
        }
        comprobar(contarEventos(e) == antes + 1, "El rechazo debe generar exactamente un evento.");
        comprobarUltimoEvento(e, usuario, actor, "SOLICITUD_RECHAZADA", "OPERACION:" + operacion, "RECHAZADO", "DATOS_INVALIDOS");
    }

    private static byte[] camposCodificados(String... campos) {
        String[] codificados = new String[campos.length];
        for (int i = 0; i < campos.length; i++) { codificados[i] = Base64.getEncoder().encodeToString(campos[i].getBytes(StandardCharsets.UTF_8)); }
        return String.join("|", codificados).getBytes(StandardCharsets.US_ASCII);
    }

    private static void comprobarUltimoEvento(Entorno e, Integer usuario, String actor, String accion,
            String recurso, String resultado, String detalle) throws Exception {
        try (Connection c = e.admin(); Statement q = c.createStatement();
             ResultSet r = q.executeQuery("SELECT id_usuario, username_actor, accion, recurso, resultado, detalle "
                     + "FROM bitacora_seguridad ORDER BY id_evento DESC LIMIT 1")) {
            if (!r.next()) { throw new AssertionError("Falta el evento de trazabilidad."); }
            int id = r.getInt(1);
            Integer idUsuario = r.wasNull() ? null : id;
            comprobar(java.util.Objects.equals(usuario, idUsuario) && actor.equals(r.getString(2)) && accion.equals(r.getString(3))
                    && recurso.equals(r.getString(4)) && resultado.equals(r.getString(5)) && detalle.equals(r.getString(6)),
                    "El ultimo evento no identifica correctamente la accion y su resultado.");
        }
    }

    private static long ultimoIdEvento(Entorno e) throws Exception {
        try (Connection c = e.admin(); Statement q = c.createStatement(); ResultSet r = q.executeQuery("SELECT COALESCE(MAX(id_evento),0) FROM bitacora_seguridad")) {
            r.next(); return r.getLong(1);
        }
    }

    private static long contarEventos(Entorno e) throws Exception {
        try (Connection c = e.admin(); Statement q = c.createStatement(); ResultSet r = q.executeQuery("SELECT COUNT(*) FROM bitacora_seguridad")) {
            r.next(); return r.getLong(1);
        }
    }

    private static void cambiarEvento(Entorno e, long id, String detalle, String anterior, String actual) throws Exception {
        try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement(
                "UPDATE bitacora_seguridad SET detalle=?, hash_anterior=?, hash_actual=? WHERE id_evento=?")) {
            q.setString(1, detalle); q.setString(2, anterior); q.setString(3, actual); q.setLong(4, id); q.executeUpdate();
        }
    }

    private static void probarFlujoCompleto(Entorno e) throws Exception {
        String desafio = e.nuevoDesafio();
        comprobarBorrado(e.correo.referenciaOriginal);
        char[] codigo = e.correo.codigo.clone();
        char[] incorrecto = codigo.clone();
        incorrecto[0] = incorrecto[0] == '0' ? '1' : '0';
        try (Mensaje r = e.verificar(desafio, incorrecto)) {
            comprobar(r.getEstado() == 422, "No se rechazo el codigo incorrecto.");
        }
        String token;
        try (Mensaje r = e.verificar(desafio, codigo.clone())) {
            comprobar(r.getEstado() == 200, "No se completo el acceso.");
            token = e.texto(r);
        }
        DecodedJWT acceso = e.jwt.verificarAcceso(token);
        comprobar(acceso.getSubject().equals(Integer.toString(e.idUsuario))
                && acceso.getClaim("rol").asString().equals("OPERADOR")
                && acceso.getClaim("username").asString().equals(e.username),
                "El token no conserva la identidad real del servidor.");
        comprobar(acceso.getExpiresAt().after(new Date()) && acceso.getId() != null,
                "El token carece de expiracion o identificador.");
        try (Mensaje r = e.verificar(desafio, codigo)) {
            comprobar(r.getEstado() == 409, "Se reutilizo un codigo.");
        }
        esperarRechazo(() -> e.jwt.verificarAcceso(desafio));
        esperarRechazo(() -> e.jwt.verificarDesafio(token));
        int ultimo = token.lastIndexOf('.') + 1;
        String alterado = token.substring(0, ultimo) + (token.charAt(ultimo) == 'A' ? 'B' : 'A')
                + token.substring(ultimo + 1);
        esperarRechazo(() -> e.jwt.verificarAcceso(alterado));
        byte[] invalido = new byte[] {1, 2, 3};
        try (Mensaje r = e.enviar("INICIAR_SESION", invalido)) {
            comprobar(r.getEstado() == 400, "Se acepto un cuerpo invalido.");
        }
    }

    private static void probarIntentos(Entorno e) throws Exception {
        String desafio = e.nuevoDesafio();
        char[] incorrecto = e.correo.codigo.clone();
        incorrecto[0] = incorrecto[0] == '0' ? '1' : '0';
        for (int intento = 0; intento < 3; intento++) {
            try (Mensaje r = e.verificar(desafio, incorrecto.clone())) {
                comprobar(r.getEstado() == (intento == 2 ? 423 : 422), "Limite de intentos incorrecto.");
            }
        }
        Arrays.fill(incorrecto, '\0');
        try (Mensaje r = e.verificar(desafio, e.correo.codigo.clone())) {
            comprobar(r.getEstado() == 423, "Un codigo agotado permitio acceso.");
        }
    }

    private static void probarExpiracion(Entorno e) throws Exception {
        String desafio = e.nuevoDesafio();
        int id = e.jwt.verificarDesafio(desafio).getClaim("codigo").asInt();
        try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement(
                "UPDATE codigos_verificacion SET fecha_expiracion = ? WHERE id_codigo = ?")) {
            q.setLong(1, System.currentTimeMillis() - 1000);
            q.setInt(2, id);
            q.executeUpdate();
        }
        try (Mensaje r = e.verificar(desafio, e.correo.codigo.clone())) {
            comprobar(r.getEstado() == 410, "Se acepto un codigo vencido.");
        }
        String expirado = JWT.create().withIssuer("SecureVault").withAudience("securevault-mfa")
                .withSubject(Integer.toString(e.idUsuario)).withJWTId(UUID.randomUUID().toString())
                .withClaim("tipo", "DESAFIO_MFA").withClaim("codigo", id)
                .withIssuedAt(Date.from(Instant.now().minusSeconds(120)))
                .withExpiresAt(Date.from(Instant.now().minusSeconds(60)))
                .sign(Algorithm.HMAC256(e.secretoJwt));
        try (Mensaje r = e.verificar(expirado, e.correo.codigo.clone())) {
            comprobar(r.getEstado() == 410, "Se acepto una referencia vencida.");
        }
    }

    private static void probarDesafios(Entorno e) throws Exception {
        String desafio = e.nuevoDesafio();
        int ultimo = desafio.lastIndexOf('.') + 1;
        String alterado = desafio.substring(0, ultimo) + (desafio.charAt(ultimo) == 'A' ? 'B' : 'A')
                + desafio.substring(ultimo + 1);
        try (Mensaje r = e.verificar(alterado, e.correo.codigo.clone())) {
            comprobar(r.getEstado() == 401, "Se acepto una referencia manipulada.");
        }
        char[] primera = e.correo.codigo.clone();
        String segundo = e.nuevoDesafio();
        char[] segunda = e.correo.codigo.clone();
        try (Mensaje r = e.verificar(desafio, primera)) {
            comprobar(r.getEstado() == 200, "La referencia no identifica su propio intento.");
        }
        try (Mensaje r = e.verificar(segundo, segunda)) {
            comprobar(r.getEstado() == 200, "Los intentos se mezclaron.");
        }
    }

    private static void probarConcurrencia(Entorno e) throws Exception {
        String desafio = e.nuevoDesafio();
        char[] codigo = e.correo.codigo.clone();
        ExecutorService ejecutor = Executors.newFixedThreadPool(2);
        try {
            Future<ServicioSesion.Resultado> a = ejecutor.submit(() -> e.servicio.verificar(desafio, codigo.clone()));
            Future<ServicioSesion.Resultado> b = ejecutor.submit(() -> e.servicio.verificar(desafio, codigo.clone()));
            int ra = a.get().estado;
            int rb = b.get().estado;
            comprobar((ra == 200 && rb == 409) || (ra == 409 && rb == 200),
                    "Se consumio el codigo mas de una vez.");
        } finally {
            Arrays.fill(codigo, '\0');
            ejecutor.shutdownNow();
        }
    }

    private static void probarFalloCorreo(Entorno e) throws Exception {
        e.correo.fallar = true;
        try (Mensaje r = e.iniciar(e.username, e.contrasena.clone())) {
            comprobar(r.getEstado() == 503 && e.texto(r).equals("CORREO_NO_DISPONIBLE"),
                    "El fallo de correo se trato como exito.");
        } finally {
            e.correo.fallar = false;
        }
        try (Connection c = e.admin(); Statement q = c.createStatement();
             ResultSet r = q.executeQuery("SELECT usado FROM codigos_verificacion ORDER BY id_codigo DESC LIMIT 1")) {
            comprobar(r.next() && r.getBoolean(1), "Un envio fallido dejo el codigo habilitado.");
        }
        comprobarBorrado(e.correo.referenciaOriginal);
        try {
            new EnviadorCorreo(e.configuracion).enviar("prueba@example.invalid", new char[] {'0','0','0','0','0','0'});
            throw new AssertionError("Se envio correo a un servidor SMTP inexistente.");
        } catch (MessagingException ex) {
            pruebas++;
        }
    }

    private static void probarBitacora(Entorno e) throws Exception {
        String anterior = String.format("%064d", 0);
        int eventos = 0;
        try (Connection c = e.admin(); Statement q = c.createStatement();
             ResultSet r = q.executeQuery("SELECT * FROM bitacora_seguridad ORDER BY id_evento")) {
            while (r.next()) {
                int valor = r.getInt("id_usuario");
                Integer usuario = r.wasNull() ? null : valor;
                String calculado = Bitacora.calcularHash(r.getString("fecha_evento"), usuario,
                        r.getString("username_actor"), r.getString("accion"), r.getString("recurso"),
                        r.getString("resultado"), r.getString("detalle"), r.getString("hash_anterior"));
                if (!anterior.equals(r.getString("hash_anterior")) || !calculado.equals(r.getString("hash_actual"))) {
                    throw new AssertionError("La cadena de bitacora no es integra.");
                }
                anterior = calculado;
                eventos++;
            }
        }
        comprobar(eventos >= 10, "No se registraron los eventos de autenticacion.");
        comprobar(e.correo.envios > 0, "No se ejercito el envio controlado.");
    }

    private static void probarRegistroOrden(Entorno e) throws Exception {
        securevault.cliente.configuracion.Configuracion clienteConfig = securevault.cliente.configuracion.Configuracion.cargar(
                e.temporal.resolve("cliente.properties.local"));
        securevault.cliente.modelo.servicio.ServicioSesion sesionesCliente =
                new securevault.cliente.modelo.servicio.ServicioSesion(clienteConfig);
        String desafio = sesionesCliente.iniciar(e.username, new securevault.cliente.seguridad.SecretoTemporal(e.contrasena));
        securevault.cliente.modelo.pojo.Sesion sesion = sesionesCliente.verificar(desafio,
                new securevault.cliente.seguridad.SecretoTemporal(e.correo.codigo));
        try (securevault.cliente.seguridad.LlavesLocales llaves = securevault.cliente.seguridad.LlavesLocales.cargar(clienteConfig)) {
            securevault.cliente.modelo.servicio.ServicioOrdenes cliente =
                    new securevault.cliente.modelo.servicio.ServicioOrdenes(clienteConfig);
            byte[] contenido = "%PDF-1.4 prueba".getBytes(StandardCharsets.US_ASCII);
            securevault.cliente.modelo.pojo.DocumentoAdjunto doc =
                    new securevault.cliente.modelo.pojo.DocumentoAdjunto("respaldo.pdf", contenido);
            securevault.cliente.modelo.pojo.OrdenRegistro orden = new securevault.cliente.modelo.pojo.OrdenRegistro(
                    "1250.5", "Proveedor | Norte", "Compra\nmensual", java.util.Collections.singletonList(doc));
            int id = cliente.registrar(sesion.getToken(), sesion.getUsername(), orden, llaves.getPrivada());
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement(
                    "SELECT id_solicitante, estado, monto_cifrado, beneficiario_cifrado FROM ordenes WHERE id_orden = ?")) {
                q.setInt(1, id);
                try (ResultSet r = q.executeQuery()) {
                    comprobar(r.next() && r.getInt(1) == e.idUsuario && r.getString(2).equals("PENDIENTE"),
                            "La orden no se guardo para el usuario autenticado.");
                    byte[] llave = e.configuracion.getAesReposoBytes();
                    try (securevault.servidor.seguridad.CifradoReposo cifrado = new securevault.servidor.seguridad.CifradoReposo(llave)) {
                        comprobar(!r.getString(3).equals("1250.50") && cifrado.descifrar(r.getString(3)).equals("1250.50")
                                && cifrado.descifrar(r.getString(4)).equals("Proveedor | Norte"),
                                "Los campos sensibles no se conservaron cifrados.");
                    } finally { Arrays.fill(llave, (byte) 0); }
                }
                try (PreparedStatement documentos = c.prepareStatement("SELECT nombre, tipo, contenido FROM documentos WHERE id_orden = ?")) {
                    documentos.setInt(1, id);
                    try (ResultSet r = documentos.executeQuery()) {
                        comprobar(r.next() && r.getString(1).equals("respaldo.pdf") && r.getString(2).equals("pdf")
                                && Arrays.equals(r.getBytes(3), contenido) && !r.next(), "El respaldo no se guardo correctamente.");
                    }
                }
            }
            java.security.PrivateKey incorrecta = securevault.cliente.protocolo.Llaves.cargarPrivada(e.temporal.resolve("privada.key"));
            try {
                cliente.registrar(sesion.getToken(), sesion.getUsername(), orden, incorrecta);
                throw new AssertionError("Se acepto una orden firmada con otra llave.");
            } catch (securevault.cliente.modelo.servicio.ErrorOrdenException ex) {
                comprobar(ex.getEstado() == 400, "La firma incorrecta produjo un error inesperado.");
            }
            byte[] grande = new byte[2097152];
            System.arraycopy(contenido, 0, grande, 0, contenido.length);
            securevault.cliente.modelo.pojo.OrdenRegistro excedida = new securevault.cliente.modelo.pojo.OrdenRegistro(
                    "1", "A", "B", java.util.Collections.singletonList(new securevault.cliente.modelo.pojo.DocumentoAdjunto("grande.pdf", grande)));
            try {
                cliente.registrar(sesion.getToken(), sesion.getUsername(), excedida, llaves.getPrivada());
                throw new AssertionError("No se respeto el maximo de trama configurado en el cliente.");
            } catch (securevault.cliente.red.ErrorProxyException ex) {
                comprobar(ex.getCodigo() == 413, "El exceso de tamano no se informo como 413.");
            } finally { Arrays.fill(grande, (byte) 0); }
            sesionesCliente.cerrar(sesion.getToken());
            try {
                cliente.registrar(sesion.getToken(), sesion.getUsername(), orden, llaves.getPrivada());
                throw new AssertionError("Se registro una orden con un token revocado.");
            } catch (securevault.cliente.modelo.servicio.ErrorOrdenException ex) {
                comprobar(ex.getEstado() == 401, "No se propago el rechazo de sesion al cliente.");
            }
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement("SELECT COUNT(*) FROM ordenes WHERE id_solicitante = ?")) {
                q.setInt(1, e.idUsuario);
                try (ResultSet r = q.executeQuery()) { r.next(); comprobar(r.getInt(1) == 1, "Los rechazos crearon ordenes adicionales."); }
            }
        } finally { sesion.close(); }
    }

    private static void probarFalloBitacora(Entorno e) throws Exception {
        String desafio = e.nuevoDesafio();
        try (Connection c = e.admin(); Statement q = c.createStatement()) {
            q.execute("REVOKE INSERT ON securevault_pruebas.bitacora_seguridad FROM 'sv_mfa_pruebas'@'localhost'");
        }
        try {
            try (Mensaje r = e.verificar(desafio, e.correo.codigo.clone())) {
                comprobar(r.getEstado() == 503, "Se concedio acceso sin registrar el evento.");
            }
        } finally {
            try (Connection c = e.admin(); Statement q = c.createStatement()) {
                q.execute("GRANT INSERT ON securevault_pruebas.bitacora_seguridad TO 'sv_mfa_pruebas'@'localhost'");
            }
        }
        try (Mensaje r = e.verificar(desafio, e.correo.codigo.clone())) {
            comprobar(r.getEstado() == 200, "El fallo de bitacora no revirtio el consumo del codigo.");
        }
    }

    private static void comprobarBorrado(char[] contenido) {
        for (char caracter : contenido) { if (caracter != '\0') { throw new AssertionError("Se conservo el secreto."); } }
        pruebas++;
    }

    private static void probarSesionClienteYCierre(Entorno e) throws Exception {
        securevault.cliente.modelo.servicio.ServicioSesion cliente = new securevault.cliente.modelo.servicio.ServicioSesion(
                securevault.cliente.configuracion.Configuracion.cargar(e.temporal.resolve("cliente.properties.local")));
        securevault.cliente.seguridad.SecretoTemporal clave = new securevault.cliente.seguridad.SecretoTemporal(e.contrasena);
        String desafio = cliente.iniciar(e.username, clave);
        try {
            clave.usar(captura -> { });
            throw new AssertionError("Se conservo la contrasena despues del envio.");
        } catch (IllegalStateException ex) { pruebas++; }
        securevault.cliente.modelo.pojo.Sesion sesion = cliente.verificar(desafio,
                new securevault.cliente.seguridad.SecretoTemporal(e.correo.codigo));
        comprobar(sesion.estaVigente() && sesion.getUsuario() == e.idUsuario
                && sesion.getUsername().equals(e.username) && sesion.getRol().equals("OPERADOR"),
                "El cliente no interpreto la identidad de la sesion.");
        securevault.cliente.seguridad.LlavesLocales llaves = cliente.cargarLlaves();
        comprobar(llaves.getPrivada() != null && llaves.getPublicaServidor() != null, "No se cargaron las llaves locales.");
        llaves.close();
        try { llaves.getPrivada(); throw new AssertionError("Se conservaron llaves despues del descarte."); }
        catch (IllegalStateException ex) { pruebas++; }
        String token = sesion.getToken();
        ServicioSesion.SesionActiva acceso = e.servicio.validarAcceso(token);
        cliente.cerrar(token);
        cliente.cerrar(token);
        try { e.servicio.validarAcceso(token); throw new AssertionError("Se acepto un token revocado."); }
        catch (SecurityException ex) { pruebas++; }
        try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement("SELECT COUNT(*) FROM tokens_revocados WHERE jti = ?")) {
            q.setString(1, acceso.jti);
            try (ResultSet r = q.executeQuery()) { r.next(); comprobar(r.getInt(1) == 1, "La revocacion esta duplicada o ausente."); }
        }
        try (Mensaje r = e.enviar("CERRAR_SESION", desafio.getBytes(StandardCharsets.UTF_8))) {
            comprobar(r.getEstado() == 401, "Se uso una referencia MFA como token de sesion.");
        }
        sesion.close();
        comprobar(sesion.getToken() == null && sesion.getUsername() == null && !sesion.estaVigente(),
                "El descarte no limpio los datos locales.");
    }

    private static void probarConsultaOrdenes(Entorno e) throws Exception {
        securevault.cliente.configuracion.Configuracion config = securevault.cliente.configuracion.Configuracion.cargar(
                e.temporal.resolve("cliente.properties.local"));
        securevault.cliente.modelo.servicio.ServicioSesion acceso = new securevault.cliente.modelo.servicio.ServicioSesion(config);
        securevault.cliente.modelo.servicio.ServicioOrdenes cliente = new securevault.cliente.modelo.servicio.ServicioOrdenes(config);
        String referencia = acceso.iniciar(e.username, new securevault.cliente.seguridad.SecretoTemporal(e.contrasena));
        securevault.cliente.modelo.pojo.Sesion operador = acceso.verificar(referencia,
                new securevault.cliente.seguridad.SecretoTemporal(e.correo.codigo));
        int otroUsuario = 0;
        try {
            java.util.List<securevault.cliente.modelo.pojo.OrdenResumen> lista = cliente.consultar(operador.getToken());
            comprobar(lista.size() == 1 && lista.get(0).getSolicitante().equals(e.username), "No se filtraron las ordenes propias.");
            int propia = lista.get(0).getId();
            securevault.cliente.modelo.pojo.OrdenDetalle detalle = cliente.obtenerDetalle(operador.getToken(), propia);
            comprobar(detalle.getResumen().getBeneficiario().equals("Proveedor | Norte")
                    && detalle.getDescripcion().equals("Compra\nmensual") && detalle.getDocumentos().size() == 1,
                    "El detalle real no coincide con la orden registrada.");
            securevault.cliente.modelo.pojo.DocumentoDescargado documento = cliente.obtenerDocumento(
                    operador.getToken(), detalle.getDocumentos().get(0));
            comprobar(Arrays.equals(documento.getContenido(), "%PDF-1.4 prueba".getBytes(StandardCharsets.US_ASCII)),
                    "El respaldo real no coincide.");
            int ajena;
            int respaldoAjeno;
            try (Connection c = e.admin()) {
                try (PreparedStatement q = c.prepareStatement("INSERT INTO usuarios (nombre, apellido_paterno, username, "
                        + "password_hash, password_salt, correo, id_rol) SELECT 'Otro', 'Operador', ?, password_hash, "
                        + "password_salt, ?, 1 FROM usuarios WHERE id_usuario = ?", Statement.RETURN_GENERATED_KEYS)) {
                    q.setString(1, e.username + "_otro"); q.setString(2, e.username + "_otro@example.invalid"); q.setInt(3, e.idUsuario);
                    q.executeUpdate();
                    try (ResultSet r = q.getGeneratedKeys()) { r.next(); otroUsuario = r.getInt(1); }
                }
                try (PreparedStatement q = c.prepareStatement("INSERT INTO ordenes (id_solicitante, monto_cifrado, "
                        + "beneficiario_cifrado, descripcion, fecha_registro, firma_solicitante, estado) SELECT ?, monto_cifrado, "
                        + "beneficiario_cifrado, descripcion, fecha_registro, firma_solicitante, 'PENDIENTE' FROM ordenes "
                        + "WHERE id_orden = ?", Statement.RETURN_GENERATED_KEYS)) {
                    q.setInt(1, otroUsuario); q.setInt(2, propia); q.executeUpdate();
                    try (ResultSet r = q.getGeneratedKeys()) { r.next(); ajena = r.getInt(1); }
                }
                try (PreparedStatement q = c.prepareStatement("INSERT INTO documentos (id_orden, nombre, tipo, tamano, contenido) "
                        + "SELECT ?, nombre, tipo, tamano, contenido FROM documentos WHERE id_orden = ?", Statement.RETURN_GENERATED_KEYS)) {
                    q.setInt(1, ajena); q.setInt(2, propia); q.executeUpdate();
                    try (ResultSet r = q.getGeneratedKeys()) { r.next(); respaldoAjeno = r.getInt(1); }
                }
            }
            comprobar(cliente.consultar(operador.getToken()).size() == 1, "El operador recibio ordenes ajenas.");
            try { cliente.obtenerDetalle(operador.getToken(), ajena); throw new AssertionError("Se filtro el detalle ajeno."); }
            catch (securevault.cliente.modelo.servicio.ErrorOrdenException ex) { comprobar(ex.getEstado() == 403, "No se denego detalle ajeno."); }
            securevault.cliente.modelo.pojo.DocumentoResumen resumenAjeno = new securevault.cliente.modelo.pojo.DocumentoResumen(
                    respaldoAjeno, documento.getResumen().getNombre(), "pdf", documento.getContenido().length);
            try { cliente.obtenerDocumento(operador.getToken(), resumenAjeno); throw new AssertionError("Se filtro un respaldo ajeno."); }
            catch (securevault.cliente.modelo.servicio.ErrorOrdenException ex) { comprobar(ex.getEstado() == 403, "No se denego respaldo ajeno."); }
            cambiarRol(e, 2);
            String referenciaAutorizador = acceso.iniciar(e.username, new securevault.cliente.seguridad.SecretoTemporal(e.contrasena));
            securevault.cliente.modelo.pojo.Sesion autorizador = acceso.verificar(referenciaAutorizador,
                    new securevault.cliente.seguridad.SecretoTemporal(e.correo.codigo));
            try {
                comprobar(cliente.consultar(autorizador.getToken()).size() == 2, "El autorizador no recibio las pendientes.");
                comprobar(cliente.obtenerDetalle(autorizador.getToken(), ajena).getResumen().getId() == ajena,
                        "El autorizador no pudo revisar la orden.");
                comprobar(cliente.obtenerDocumento(autorizador.getToken(), resumenAjeno).getContenido().length > 0,
                        "El autorizador no pudo revisar los respaldos.");
                try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement("UPDATE ordenes SET estado = 'RECHAZADA' WHERE id_orden = ?")) {
                    q.setInt(1, ajena); q.executeUpdate();
                }
                java.util.List<securevault.cliente.modelo.pojo.OrdenResumen> pendientes = cliente.consultar(autorizador.getToken());
                comprobar(pendientes.size() == 1 && pendientes.get(0).getEstado().equals("PENDIENTE"),
                        "El autorizador recibio una orden resuelta.");
            } finally { acceso.cerrar(autorizador.getToken()); autorizador.close(); }
            cambiarRol(e, 3);
            String referenciaAuditor = acceso.iniciar(e.username, new securevault.cliente.seguridad.SecretoTemporal(e.contrasena));
            securevault.cliente.modelo.pojo.Sesion auditor = acceso.verificar(referenciaAuditor,
                    new securevault.cliente.seguridad.SecretoTemporal(e.correo.codigo));
            try {
                try { cliente.consultar(auditor.getToken()); throw new AssertionError("El auditor consulto ordenes."); }
                catch (securevault.cliente.modelo.servicio.ErrorOrdenException ex) { comprobar(ex.getEstado() == 403, "No se denego el rol auditor."); }
            } finally { acceso.cerrar(auditor.getToken()); auditor.close(); }
            acceso.cerrar(operador.getToken());
            try { cliente.consultar(operador.getToken()); throw new AssertionError("Se consulto con un token revocado."); }
            catch (securevault.cliente.modelo.servicio.ErrorOrdenException ex) { comprobar(ex.getEstado() == 401, "No se denego la sesion revocada."); }
        } finally {
            operador.close();
            cambiarRol(e, 1);
            if (otroUsuario > 0) {
                try (Connection c = e.admin(); PreparedStatement documentos = c.prepareStatement(
                        "DELETE d FROM documentos d JOIN ordenes o ON d.id_orden=o.id_orden WHERE o.id_solicitante=?");
                     PreparedStatement ordenes = c.prepareStatement("DELETE FROM ordenes WHERE id_solicitante=?");
                     PreparedStatement usuario = c.prepareStatement("DELETE FROM usuarios WHERE id_usuario=?")) {
                    documentos.setInt(1, otroUsuario); documentos.executeUpdate();
                    ordenes.setInt(1, otroUsuario); ordenes.executeUpdate();
                    usuario.setInt(1, otroUsuario); usuario.executeUpdate();
                }
            }
        }
    }

    private static void probarResolucionOrdenes(Entorno e) throws Exception {
        securevault.cliente.configuracion.Configuracion config = securevault.cliente.configuracion.Configuracion.cargar(
                e.temporal.resolve("cliente.properties.local"));
        securevault.cliente.modelo.servicio.ServicioSesion acceso = new securevault.cliente.modelo.servicio.ServicioSesion(config);
        securevault.cliente.modelo.servicio.ServicioOrdenes cliente = new securevault.cliente.modelo.servicio.ServicioOrdenes(config);
        java.security.PrivateKey operador = securevault.cliente.protocolo.Llaves.cargarPrivada(e.temporal.resolve("usuario.key"));
        java.security.PrivateKey supervisor = securevault.cliente.protocolo.Llaves.cargarPrivada(e.temporal.resolve("autorizador.key"));
        String referencia = acceso.iniciar(e.username, new SecretoTemporal(e.contrasena));
        Sesion solicitante = acceso.verificar(referencia, new SecretoTemporal(e.correo.codigo));
        referencia = acceso.iniciar(e.usernameAutorizador, new SecretoTemporal(e.contrasena));
        Sesion autorizador = acceso.verificar(referencia, new SecretoTemporal(e.correo.codigo));
        try {
            int id = cliente.consultar(solicitante.getToken()).get(0).getId();
            esperarErrorOrden(() -> cliente.solicitarCodigo(solicitante.getToken(), id, Decision.AUTORIZAR), "ROL_NO_AUTORIZADO");
            esperarErrorOrden(() -> cliente.resolver(autorizador.getToken(), e.usernameAutorizador, id,
                    Decision.AUTORIZAR, new SecretoTemporal("012345".toCharArray()), supervisor), "CODIGO_NO_DISPONIBLE");
            char[] codigo = solicitarMfaResolucion(e, cliente, autorizador, id, Decision.AUTORIZAR);
            esperarErrorOrden(() -> cliente.resolver(autorizador.getToken(), e.usernameAutorizador, id,
                    Decision.RECHAZAR, new SecretoTemporal(codigo), supervisor), "CODIGO_NO_DISPONIBLE");
            esperarErrorOrden(() -> cliente.resolver(autorizador.getToken(), e.usernameAutorizador, id,
                    Decision.AUTORIZAR, new SecretoTemporal(codigo), operador), "FIRMA_AUTORIZADOR_INVALIDA");
            char[] incorrecto = codigo.clone();
            incorrecto[0] = incorrecto[0] == '0' ? '1' : '0';
            esperarErrorOrden(() -> cliente.resolver(autorizador.getToken(), e.usernameAutorizador, id,
                    Decision.AUTORIZAR, new SecretoTemporal(incorrecto), supervisor), "CODIGO_INCORRECTO");
            Arrays.fill(incorrecto, '\0');
            comprobar(cliente.resolver(autorizador.getToken(), e.usernameAutorizador, id, Decision.AUTORIZAR,
                    new SecretoTemporal(codigo), supervisor).equals("AUTORIZADA"), "No se autorizo por el canal real.");
            esperarErrorOrden(() -> cliente.resolver(autorizador.getToken(), e.usernameAutorizador, id,
                    Decision.AUTORIZAR, new SecretoTemporal(codigo), supervisor), "ORDEN_YA_RESUELTA");
            Arrays.fill(codigo, '\0');
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement(
                    "SELECT o.estado, o.id_autorizador, o.fecha_resolucion, o.firma_autorizador, cv.usado "
                    + "FROM ordenes o JOIN codigos_verificacion cv ON cv.id_orden=o.id_orden WHERE o.id_orden=?")) {
                q.setInt(1, id);
                try (ResultSet r = q.executeQuery()) {
                    comprobar(r.next() && r.getString(1).equals("AUTORIZADA") && r.getInt(2) == e.idAutorizador
                            && r.getBoolean(5), "No se guardaron resolucion y consumo de MFA juntos.");
                    java.security.PublicKey publica = securevault.servidor.protocolo.Llaves.publicaDesdeBase64(
                            e.configuracion.getLlavePublicaUsuario(e.usernameAutorizador));
                    comprobar(Firmas.verificar(Firmas.cadenaResolucion(id, e.usernameAutorizador, "AUTORIZAR", r.getLong(3)),
                            r.getString(4), publica), "La firma persistida no prueba la resolucion.");
                }
            }
            comprobar(cliente.consultar(autorizador.getToken()).isEmpty(), "La orden autorizada sigue pendiente.");
            comprobar(cliente.obtenerDetalle(solicitante.getToken(), id).getResumen().getEstado().equals("AUTORIZADA"),
                    "El solicitante no recibe el estado actualizado.");

            securevault.cliente.modelo.pojo.OrdenRegistro nueva = new securevault.cliente.modelo.pojo.OrdenRegistro(
                    "27.50", "Proveedor", "Compra", java.util.Collections.singletonList(
                            new securevault.cliente.modelo.pojo.DocumentoAdjunto("respaldo.pdf", "%PDF-1.4".getBytes(StandardCharsets.US_ASCII))));
            int alterada = cliente.registrar(solicitante.getToken(), e.username, nueva, operador);
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement("UPDATE ordenes SET firma_solicitante='AAAA' WHERE id_orden=?")) {
                q.setInt(1, alterada); q.executeUpdate();
            }
            esperarErrorOrden(() -> cliente.solicitarCodigo(autorizador.getToken(), alterada, Decision.AUTORIZAR), "FIRMA_SOLICITANTE_INVALIDA");
            char[] rechazo = solicitarMfaResolucion(e, cliente, autorizador, alterada, Decision.RECHAZAR);
            comprobar(cliente.resolver(autorizador.getToken(), e.usernameAutorizador, alterada, Decision.RECHAZAR,
                    new SecretoTemporal(rechazo), supervisor).equals("RECHAZADA"), "La firma del solicitante invalida impidio rechazar.");
            Arrays.fill(rechazo, '\0');

            int pendiente = cliente.registrar(solicitante.getToken(), e.username, nueva, operador);
            char[] vencido = solicitarMfaResolucion(e, cliente, autorizador, pendiente, Decision.AUTORIZAR);
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement("UPDATE ordenes SET descripcion='Compra alterada' WHERE id_orden=?")) {
                q.setInt(1, pendiente); q.executeUpdate();
            }
            esperarErrorOrden(() -> cliente.resolver(autorizador.getToken(), e.usernameAutorizador, pendiente,
                    Decision.AUTORIZAR, new SecretoTemporal(vencido), supervisor), "FIRMA_SOLICITANTE_INVALIDA");
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement("UPDATE ordenes SET descripcion='Compra' WHERE id_orden=?")) {
                q.setInt(1, pendiente); q.executeUpdate();
            }
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement(
                    "UPDATE codigos_verificacion SET fecha_expiracion=? WHERE id_orden=? AND proposito='RESOLUCION'")) {
                q.setLong(1, System.currentTimeMillis() - 1000); q.setInt(2, pendiente); q.executeUpdate();
            }
            esperarErrorOrden(() -> cliente.resolver(autorizador.getToken(), e.usernameAutorizador, pendiente,
                    Decision.AUTORIZAR, new SecretoTemporal(vencido), supervisor), "CODIGO_EXPIRADO");
            Arrays.fill(vencido, '\0');
            char[] agotado = solicitarMfaResolucion(e, cliente, autorizador, pendiente, Decision.AUTORIZAR);
            char[] malo = agotado.clone(); malo[0] = malo[0] == '0' ? '1' : '0';
            for (int i = 0; i < 3; i++) {
                esperarErrorOrden(() -> cliente.resolver(autorizador.getToken(), e.usernameAutorizador, pendiente,
                        Decision.AUTORIZAR, new SecretoTemporal(malo), supervisor), i == 2 ? "INTENTOS_AGOTADOS" : "CODIGO_INCORRECTO");
            }
            esperarErrorOrden(() -> cliente.resolver(autorizador.getToken(), e.usernameAutorizador, pendiente,
                    Decision.AUTORIZAR, new SecretoTemporal(agotado), supervisor), "INTENTOS_AGOTADOS");
            Arrays.fill(agotado, '\0'); Arrays.fill(malo, '\0');

            char[] simultaneo = solicitarMfaResolucion(e, cliente, autorizador, pendiente, Decision.AUTORIZAR);
            long fecha = System.currentTimeMillis();
            String firma = Firmas.firmar(Firmas.cadenaResolucion(pendiente, e.usernameAutorizador, "AUTORIZAR", fecha), supervisor);
            byte[] cuerpo = DatosOrdenes.codificarResolucion(autorizador.getToken(), pendiente, Decision.AUTORIZAR, fecha, simultaneo, firma);
            ExecutorService hilos = Executors.newFixedThreadPool(2);
            ServicioOrdenes servicio = new ServicioOrdenes(e.configuracion, ConexionBD.obtenerInstancia(e.configuracion), e.correo);
            ServicioSesion.SesionActiva sesion = e.servicio.validarAcceso(autorizador.getToken());
            try {
                java.util.concurrent.Callable<ServicioOrdenes.Resultado> operacion = () -> {
                    try (DatosResolucion datos = DatosResolucion.leer(cuerpo)) { return servicio.resolverOrden(sesion, datos); }
                };
                Future<ServicioOrdenes.Resultado> a = hilos.submit(operacion);
                Future<ServicioOrdenes.Resultado> b = hilos.submit(operacion);
                ServicioOrdenes.Resultado ra = a.get(); ServicioOrdenes.Resultado rb = b.get();
                comprobar((ra.estado == 200 && rb.texto().equals("ORDEN_YA_RESUELTA"))
                        || (rb.estado == 200 && ra.texto().equals("ORDEN_YA_RESUELTA")), "Dos resoluciones concurrentes tuvieron exito.");
            } finally { hilos.shutdownNow(); Arrays.fill(cuerpo, (byte) 0); Arrays.fill(simultaneo, '\0'); }
            try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement(
                    "SELECT COUNT(*) FROM bitacora_seguridad WHERE recurso=? AND accion='RESOLUCION_ORDEN' AND resultado='EXITO'")) {
                q.setString(1, "ORDEN:" + pendiente);
                try (ResultSet r = q.executeQuery()) { r.next(); comprobar(r.getInt(1) == 1, "La bitacora duplico la resolucion."); }
            }
            int propia = cliente.registrar(solicitante.getToken(), e.username, nueva, operador);
            cambiarRol(e, 2);
            String desafioPropio = acceso.iniciar(e.username, new SecretoTemporal(e.contrasena));
            try (Sesion propioAutorizador = acceso.verificar(desafioPropio, new SecretoTemporal(e.correo.codigo))) {
                esperarErrorOrden(() -> cliente.solicitarCodigo(propioAutorizador.getToken(), propia, Decision.AUTORIZAR), "AUTOAUTORIZACION_PROHIBIDA");
                esperarErrorOrden(() -> cliente.resolver(propioAutorizador.getToken(), e.username, propia,
                        Decision.RECHAZAR, new SecretoTemporal("012345".toCharArray()), operador), "AUTOAUTORIZACION_PROHIBIDA");
                acceso.cerrar(propioAutorizador.getToken());
            } finally { cambiarRol(e, 1); }
        } finally {
            acceso.cerrar(solicitante.getToken()); acceso.cerrar(autorizador.getToken());
            solicitante.close(); autorizador.close();
        }
    }

    private static char[] solicitarMfaResolucion(Entorno e, securevault.cliente.modelo.servicio.ServicioOrdenes cliente,
            Sesion sesion, int id, Decision decision) throws Exception {
        try (SmtpTLS smtp = new SmtpTLS(e)) {
            cliente.solicitarCodigo(sesion.getToken(), id, decision);
            java.util.regex.Matcher captura = java.util.regex.Pattern.compile("Tu codigo de verificacion es: ([0-9]{6})")
                    .matcher(smtp.cuerpo.get());
            comprobar(captura.find(), "El correo real de resolucion no contiene seis digitos.");
            return captura.group(1).toCharArray();
        }
    }

    private static void esperarErrorOrden(Accion operacion, String codigo) throws Exception {
        try { operacion.ejecutar(); throw new AssertionError("No se rechazo: " + codigo); }
        catch (ErrorOrdenException ex) {
            comprobar(ex.getCodigo().equals(codigo), "Se esperaba " + codigo + " y se recibio " + ex.getCodigo());
            if (codigo.equals("CODIGO_NO_DISPONIBLE")) { comprobar(ex.getEstado() == 410, "La ausencia de MFA invalido la sesion."); }
        }
    }

    private static void cambiarRol(Entorno e, int rol) throws Exception {
        try (Connection c = e.admin(); PreparedStatement q = c.prepareStatement("UPDATE usuarios SET id_rol=? WHERE id_usuario=?")) {
            q.setInt(1, rol); q.setInt(2, e.idUsuario); q.executeUpdate();
        }
    }

    private static void probarRollbackCierre(Entorno e) throws Exception {
        String desafio = e.nuevoDesafio();
        String token;
        try (Mensaje r = e.verificar(desafio, e.correo.codigo.clone())) { token = e.texto(r); }
        try (Connection c = e.admin(); Statement q = c.createStatement()) {
            q.execute("REVOKE INSERT ON securevault_pruebas.bitacora_seguridad FROM 'sv_mfa_pruebas'@'localhost'");
        }
        try {
            try (Mensaje r = e.enviar("CERRAR_SESION", token.getBytes(StandardCharsets.UTF_8))) {
                comprobar(r.getEstado() == 503, "Se confirmo un cierre sin bitacora.");
            }
            comprobar(e.servicio.validarAcceso(token) != null, "El cierre fallido no revirtio la revocacion.");
        } finally {
            try (Connection c = e.admin(); Statement q = c.createStatement()) {
                q.execute("GRANT INSERT ON securevault_pruebas.bitacora_seguridad TO 'sv_mfa_pruebas'@'localhost'");
            }
        }
        try (Mensaje r = e.enviar("CERRAR_SESION", token.getBytes(StandardCharsets.UTF_8))) {
            comprobar(r.getEstado() == 200, "No se pudo cerrar despues de recuperar la bitacora.");
        }
    }

    private static void esperarRechazo(Accion accion) throws Exception {
        try { accion.ejecutar(); } catch (IllegalArgumentException | com.auth0.jwt.exceptions.JWTVerificationException ex) {
            pruebas++;
            return;
        }
        throw new AssertionError("Se acepto un token invalido.");
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) { throw new AssertionError(mensaje); }
        pruebas++;
    }

    private interface Accion { void ejecutar() throws Exception; }

    private static final class CorreoControlado extends EnviadorCorreo {
        private char[] codigo = new char[0];
        private char[] referenciaOriginal;
        private int envios;
        private boolean fallar;
        private boolean smtpReal;

        private CorreoControlado(Configuracion configuracion) { super(configuracion); }

        @Override
        public void enviar(String destinatario, char[] captura) throws MessagingException {
            Arrays.fill(codigo, '\0');
            codigo = captura.clone();
            referenciaOriginal = captura;
            envios++;
            if (fallar) { throw new MessagingException("Fallo controlado."); }
            if (smtpReal) { super.enviar(destinatario, captura); }
        }
    }

    private static final class SmtpTLS implements AutoCloseable {
        private final SSLServerSocket escucha;
        private final Thread hilo;
        private final AtomicReference<String> cuerpo = new AtomicReference<>();
        private final AtomicReference<Throwable> fallo = new AtomicReference<>();

        private SmtpTLS(Entorno e) throws Exception {
            KeyStore almacen = KeyStore.getInstance("JKS");
            char[] clave = e.propiedades.getProperty("smtp.keystore.password").toCharArray();
            try (InputStream entrada = Files.newInputStream(Paths.get(e.propiedades.getProperty("smtp.keystore")))) {
                almacen.load(entrada, clave);
            }
            KeyManagerFactory administradores = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            administradores.init(almacen, clave);
            Arrays.fill(clave, '\0');
            SSLContext contexto = SSLContext.getInstance("TLSv1.2");
            contexto.init(administradores.getKeyManagers(), null, null);
            escucha = (SSLServerSocket) contexto.getServerSocketFactory().createServerSocket();
            escucha.bind(new java.net.InetSocketAddress("127.0.0.1", e.configuracion.getSmtpPuerto()));
            escucha.setSoTimeout(10000);
            hilo = new Thread(() -> {
                try (SSLSocket socket = (SSLSocket) escucha.accept()) {
                    socket.setSoTimeout(10000);
                    try (BufferedReader entrada = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                         PrintWriter salida = new PrintWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8))) {
                        responder(salida, "220 localhost prueba");
                        String linea;
                        while ((linea = entrada.readLine()) != null) {
                            if (linea.startsWith("EHLO")) {
                                responder(salida, "250-localhost\r\n250 AUTH PLAIN");
                            } else if (linea.startsWith("AUTH PLAIN")) {
                                responder(salida, "235 Autenticado");
                            } else if (linea.startsWith("MAIL FROM") || linea.startsWith("RCPT TO")) {
                                responder(salida, "250 Aceptado");
                            } else if (linea.equals("DATA")) {
                                responder(salida, "354 Envia el contenido");
                                StringBuilder texto = new StringBuilder();
                                while ((linea = entrada.readLine()) != null && !linea.equals(".")) {
                                    texto.append(linea).append('\n');
                                }
                                cuerpo.set(texto.toString());
                                responder(salida, "250 Recibido");
                            } else if (linea.equals("QUIT")) {
                                responder(salida, "221 Cerrando");
                                break;
                            } else { responder(salida, "250 Aceptado"); }
                        }
                    }
                } catch (Exception ex) { fallo.set(ex); }
            });
            hilo.start();
        }

        private static void responder(PrintWriter salida, String linea) {
            salida.print(linea + "\r\n");
            salida.flush();
        }

        @Override
        public void close() throws Exception {
            escucha.close();
            hilo.join(5000);
            if (fallo.get() != null || hilo.isAlive()) {
                throw new AssertionError("Fallo la prueba SMTP por TLS.", fallo.get());
            }
        }
    }

    private static final class Entorno implements AutoCloseable {
        private final Path temporal = Files.createTempDirectory("securevault-mfa-");
        private final Properties propiedades = new Properties();
        private final String username = "prueba_" + UUID.randomUUID().toString().substring(0, 12);
        private final char[] contrasena = new char[] {'P','r','u','e','b','a','_','4','2','!'};
        private final byte[] secretoJwt = new byte[32];
        private final int idUsuario;
        private final String usernameAutorizador = username + "_aut";
        private final int idAutorizador;
        private final Configuracion configuracion;
        private final CorreoControlado correo;
        private final ServicioSesion servicio;
        private final JwtUtil jwt;
        private final ServidorTCP servidor;
        private final ServerSocket proxy = new ServerSocket(0);
        private final Thread hiloServidor;
        private final Thread hiloProxy;
        private final AtomicReference<Throwable> fallo = new AtomicReference<>();

        private Entorno(Path ruta) throws Exception {
            try (InputStream entrada = Files.newInputStream(ruta)) { propiedades.load(entrada); }
            String url = propiedades.getProperty("bd.url", "");
            if (!url.matches("jdbc:mysql://(127\\.0\\.0\\.1|localhost):[0-9]+/securevault_pruebas(\\?.*)?")) {
                throw new IllegalStateException("Solo se permite una BD local llamada securevault_pruebas.");
            }
            Class.forName("com.mysql.cj.jdbc.Driver");
            try (Connection c = admin()) {
                if (!"securevault_pruebas".equals(c.getCatalog())) { throw new IllegalStateException("BD incorrecta."); }
                byte[] sal = HashContrasena.nuevaSal();
                byte[] hash = HashContrasena.derivar(contrasena, sal);
                try (PreparedStatement q = c.prepareStatement("INSERT INTO usuarios (nombre, apellido_paterno, "
                        + "username, password_hash, password_salt, correo, id_rol) VALUES ('Prueba','MFA',?,?,?,?,1)",
                        Statement.RETURN_GENERATED_KEYS)) {
                    q.setString(1, username);
                    q.setString(2, HashContrasena.aHex(hash));
                    q.setString(3, HashContrasena.aHex(sal));
                    q.setString(4, username + "@example.invalid");
                    q.executeUpdate();
                    try (ResultSet r = q.getGeneratedKeys()) { r.next(); idUsuario = r.getInt(1); }
                } finally { Arrays.fill(sal, (byte) 0); Arrays.fill(hash, (byte) 0); }
                try (PreparedStatement q = c.prepareStatement("INSERT INTO usuarios (nombre, apellido_paterno, username, "
                        + "password_hash, password_salt, correo, id_rol) SELECT 'Prueba', 'Supervisor', ?, password_hash, "
                        + "password_salt, ?, 2 FROM usuarios WHERE id_usuario=?", Statement.RETURN_GENERATED_KEYS)) {
                    q.setString(1, usernameAutorizador); q.setString(2, usernameAutorizador + "@example.invalid");
                    q.setInt(3, idUsuario); q.executeUpdate();
                    try (ResultSet r = q.getGeneratedKeys()) { r.next(); idAutorizador = r.getInt(1); }
                }
            }
            KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
            generador.initialize(2048);
            KeyPair par = generador.generateKeyPair();
            Files.write(temporal.resolve("privada.key"), par.getPrivate().getEncoded());
            Files.write(temporal.resolve("publica.key"), par.getPublic().getEncoded());
            KeyPair usuarioLlaves = generador.generateKeyPair();
            Files.write(temporal.resolve("usuario.key"), usuarioLlaves.getPrivate().getEncoded());
            KeyPair autorizadorLlaves = generador.generateKeyPair();
            Files.write(temporal.resolve("autorizador.key"), autorizadorLlaves.getPrivate().getEncoded());
            new java.security.SecureRandom().nextBytes(secretoJwt);
            byte[] psk = new byte[32];
            new java.security.SecureRandom().nextBytes(psk);
            byte[] reposo = new byte[16];
            new java.security.SecureRandom().nextBytes(reposo);
            String entorno = "SV_ACCESS_KEY_ID=prueba\nSV_PSK=" + Base64.getEncoder().encodeToString(psk)
                    + "\nSV_AES_REPOSO=" + Base64.getEncoder().encodeToString(reposo)
                    + "\nSV_JWT_SECRET=" + Base64.getEncoder().encodeToString(secretoJwt)
                    + "\nSV_DB_PASSWORD=" + propiedades.getProperty("bd.password")
                    + "\nSV_SMTP_USER=prueba@example.invalid\nSV_SMTP_PASSWORD=prueba\n";
            Arrays.fill(psk, (byte) 0);
            Arrays.fill(reposo, (byte) 0);
            Files.write(temporal.resolve(".env"), entorno.getBytes(StandardCharsets.UTF_8));
            int puerto;
            try (ServerSocket reserva = new ServerSocket(0)) { puerto = reserva.getLocalPort(); }
            int smtp;
            try (ServerSocket reserva = new ServerSocket(0)) { smtp = reserva.getLocalPort(); }
            String config = "ip.escucha=127.0.0.1\npuerto=" + puerto + "\ntrama.maximo.bytes=65536\nrespuesta.maximo.bytes=65536"
                    + "\nbd.url=" + url + "\nbd.usuario=" + propiedades.getProperty("bd.usuario")
                    + "\ntoken.minutos=4\ncodigo.minutos=5\ncodigo.intentos=3\nsmtp.host=127.0.0.1\nsmtp.puerto="
                    + smtp + "\nsmtp.seguridad=SSL\nllave.privada.servidor.ruta=privada.key\n"
                    + "llave.publica." + username + "=" + Base64.getEncoder().encodeToString(usuarioLlaves.getPublic().getEncoded()) + "\n"
                    + "llave.publica." + usernameAutorizador + "=" + Base64.getEncoder().encodeToString(autorizadorLlaves.getPublic().getEncoded()) + "\n";
            Path archivoServidor = temporal.resolve("servidor.properties.local");
            Files.write(archivoServidor, config.getBytes(StandardCharsets.UTF_8));
            configuracion = Configuracion.cargar(archivoServidor);
            correo = new CorreoControlado(configuracion);
            servicio = new ServicioSesion(configuracion, ConexionBD.obtenerInstancia(configuracion), correo);
            jwt = new JwtUtil(secretoJwt);
            servidor = new ServidorTCP(configuracion, servicio);
            hiloServidor = new Thread(() -> {
                try { servidor.escuchar(); } catch (Exception ex) { fallo.set(ex); }
            });
            hiloServidor.start();
            Path archivoProxy = temporal.resolve("proxy.properties.local");
            Files.write(archivoProxy, ("puerto=" + proxy.getLocalPort() + "\nservidor.ip=127.0.0.1"
                    + "\nservidor.puerto=" + puerto + "\ntrama.maximo.bytes=65536\nlimite.peticiones.por.segundo=100"
                    + "\ntiempo.espera.cliente.ms=5000\ntiempo.espera.servidor.ms=15000\n").getBytes(StandardCharsets.UTF_8));
            securevault.proxy.configuracion.Configuracion proxyConfig =
                    securevault.proxy.configuracion.Configuracion.cargar(archivoProxy);
            securevault.proxy.seguridad.LimitadorPeticiones limitador = new securevault.proxy.seguridad.LimitadorPeticiones(100);
            hiloProxy = new Thread(() -> {
                while (!proxy.isClosed()) {
                    try {
                        Socket cliente = proxy.accept();
                        new securevault.proxy.red.ManejadorConexion(cliente, proxyConfig, limitador).run();
                    } catch (Exception ex) { if (!proxy.isClosed()) { fallo.set(ex); } }
                }
            });
            hiloProxy.start();
            Files.write(temporal.resolve("cliente.properties.local"), ("proxy.host=127.0.0.1\nproxy.puerto="
                    + proxy.getLocalPort() + "\ntiempo.conexion.ms=5000\ntiempo.respuesta.ms=20000"
                    + "\ntrama.maximo.bytes=65536\nllave.publica.servidor.ruta=publica.key"
                    + "\nllave.privada.usuario.ruta=usuario.key\n").getBytes(StandardCharsets.UTF_8));
        }

        private Connection admin() throws Exception {
            return DriverManager.getConnection(propiedades.getProperty("bd.url"),
                    propiedades.getProperty("bd.admin.usuario"), propiedades.getProperty("bd.admin.password"));
        }

        private Mensaje enviar(String operacion, byte[] datos) throws Exception {
            try (Mensaje solicitud = Mensaje.solicitud(operacion, datos)) {
                return new ConexionProxy(securevault.cliente.configuracion.Configuracion.cargar(
                        temporal.resolve("cliente.properties.local"))).enviar(solicitud);
            } finally { Arrays.fill(datos, (byte) 0); }
        }

        private Mensaje iniciar(String usuario, char[] clave) throws Exception {
            try { return enviar("INICIAR_SESION", DatosSesion.codificarInicio(usuario, clave)); }
            finally { Arrays.fill(clave, '\0'); }
        }

        private String nuevoDesafio() throws Exception {
            try (Mensaje r = iniciar(username, contrasena.clone())) {
                comprobar(r.getEstado() == 202, "No se genero el desafio MFA.");
                return texto(r);
            }
        }

        private Mensaje verificar(String desafio, char[] codigo) throws Exception {
            try { return enviar("VERIFICAR_MFA", DatosSesion.codificarMfa(desafio, codigo)); }
            finally { Arrays.fill(codigo, '\0'); }
        }

        private String texto(Mensaje mensaje) throws Exception {
            byte[] datos = mensaje.getDatos();
            try {
                return mensaje.getEstado() == 200 && "VERIFICAR_MFA".equals(mensaje.getOperacion())
                        ? DatosSesion.leerAcceso(datos).token : new String(datos, StandardCharsets.UTF_8);
            } finally { Arrays.fill(datos, (byte) 0); }
        }

        @Override
        public void close() throws Exception {
            proxy.close();
            servidor.close();
            hiloServidor.join(5000);
            hiloProxy.join(5000);
            Arrays.fill(contrasena, '\0');
            Arrays.fill(secretoJwt, (byte) 0);
            Arrays.fill(correo.codigo, '\0');
            try (Connection c = admin(); Statement q = c.createStatement()) {
                q.executeUpdate("DELETE FROM bitacora_seguridad");
                try (PreparedStatement borrarCodigos = c.prepareStatement("DELETE FROM codigos_verificacion WHERE id_usuario IN (?,?)")) {
                    borrarCodigos.setInt(1, idUsuario); borrarCodigos.setInt(2, idAutorizador); borrarCodigos.executeUpdate();
                }
                try (PreparedStatement borrarDocs = c.prepareStatement(
                        "DELETE d FROM documentos d JOIN ordenes o ON d.id_orden = o.id_orden WHERE o.id_solicitante = ?");
                     PreparedStatement borrarOrdenes = c.prepareStatement("DELETE FROM ordenes WHERE id_solicitante = ?")) {
                    borrarDocs.setInt(1, idUsuario); borrarDocs.executeUpdate();
                    borrarOrdenes.setInt(1, idUsuario); borrarOrdenes.executeUpdate();
                }
                try (PreparedStatement borrar = c.prepareStatement("DELETE FROM tokens_revocados WHERE id_usuario IN (?,?)")) {
                    borrar.setInt(1, idUsuario); borrar.setInt(2, idAutorizador); borrar.executeUpdate();
                }
                try (PreparedStatement borrarUsuario = c.prepareStatement("DELETE FROM usuarios WHERE id_usuario IN (?,?)")) {
                    borrarUsuario.setInt(1, idUsuario); borrarUsuario.setInt(2, idAutorizador); borrarUsuario.executeUpdate();
                }
            }
            try (Stream<Path> archivos = Files.walk(temporal)) {
                for (Path archivo : (Iterable<Path>) archivos.sorted(Comparator.reverseOrder())::iterator) { Files.delete(archivo); }
            }
            if (fallo.get() != null || hiloServidor.isAlive() || hiloProxy.isAlive()) {
                throw new AssertionError("El entorno no termino correctamente.", fallo.get());
            }
        }
    }
}
