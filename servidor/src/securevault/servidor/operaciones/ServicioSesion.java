package securevault.servidor.operaciones;

import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.exceptions.TokenExpiredException;
import com.auth0.jwt.interfaces.DecodedJWT;
import jakarta.mail.MessagingException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Arrays;
import securevault.servidor.configuracion.Configuracion;
import securevault.servidor.correo.EnviadorCorreo;
import securevault.servidor.datos.CodigoDAO;
import securevault.servidor.datos.ConexionBD;
import securevault.servidor.datos.TokenRevocadoDAO;
import securevault.servidor.datos.UsuarioDAO;
import securevault.servidor.dominio.Usuario;
import securevault.servidor.seguridad.Bitacora;
import securevault.servidor.seguridad.CodigoVerificacion;
import securevault.servidor.seguridad.HashContrasena;
import securevault.servidor.seguridad.JwtUtil;

public final class ServicioSesion {

    private final Configuracion configuracion;
    private final ConexionBD bd;
    private final EnviadorCorreo correo;
    private final UsuarioDAO usuarios = new UsuarioDAO();
    private final CodigoDAO codigos = new CodigoDAO();
    private final TokenRevocadoDAO tokensRevocados = new TokenRevocadoDAO();
    private final Bitacora bitacora = new Bitacora();
    private final JwtUtil jwt;

    public ServicioSesion(Configuracion configuracion, ConexionBD bd, EnviadorCorreo correo) {
        configuracion.validarAutenticacion();
        this.configuracion = configuracion;
        this.bd = bd;
        this.correo = correo;
        byte[] secreto = configuracion.getJwtSecretBytes();
        try { jwt = new JwtUtil(secreto); } finally { Arrays.fill(secreto, (byte) 0); }
    }

    public Resultado iniciar(String username, char[] contrasena) throws SQLException {
        try {
            Usuario usuario;
            try (Connection conexion = bd.obtenerConexion()) {
                usuario = usuarios.buscar(conexion, username);
            }
            boolean valida = HashContrasena.verificar(contrasena,
                    usuario == null ? null : usuario.getHash(), usuario == null ? null : usuario.getSal());
            if (!valida || usuario == null) {
                registrar(usuario, username, "CREDENCIALES", "RECHAZADO", "CREDENCIALES_INVALIDAS");
                return new Resultado(401, "CREDENCIALES_INVALIDAS");
            }
            return enviarCodigo(usuario);
        } finally {
            Arrays.fill(contrasena, '\0');
        }
    }

    private Resultado enviarCodigo(Usuario usuario) throws SQLException {
        char[] codigo = CodigoVerificacion.generar();
        byte[] sal = HashContrasena.nuevaSal();
        byte[] hash = null;
        long expiracion = Instant.now().plusSeconds(configuracion.getCodigoMinutos() * 60L).toEpochMilli();
        try {
            hash = HashContrasena.derivar(codigo, sal);
            String hashHex = HashContrasena.aHex(hash);
            String salHex = HashContrasena.aHex(sal);
            int id = bitacora.transaccion(bd, conexion -> codigos.registrar(
                    conexion, usuario.getId(), hashHex, salHex, expiracion));
            try {
                correo.enviar(usuario.getCorreo(), codigo);
            } catch (MessagingException ex) {
                bitacora.transaccion(bd, conexion -> {
                    codigos.marcarUsado(conexion, id);
                    bitacora.registrar(conexion, usuario.getId(), usuario.getUsername(),
                            "ENVIO_MFA", "ERROR", "CORREO_NO_DISPONIBLE");
                    return null;
                });
                return new Resultado(503, "CORREO_NO_DISPONIBLE");
            }
            String desafio = jwt.emitirDesafio(usuario.getId(), id, expiracion);
            registrar(usuario, usuario.getUsername(), "ENVIO_MFA", "EXITO", "CODIGO_ENVIADO");
            return new Resultado(202, desafio);
        } finally {
            Arrays.fill(codigo, '\0');
            Arrays.fill(sal, (byte) 0);
            if (hash != null) { Arrays.fill(hash, (byte) 0); }
        }
    }

    public Resultado verificar(String desafio, char[] codigo) throws SQLException {
        try {
            DecodedJWT referencia;
            try {
                referencia = jwt.verificarDesafio(desafio);
            } catch (TokenExpiredException ex) {
                registrar(null, "DESCONOCIDO", "VERIFICACION_MFA", "RECHAZADO", "DESAFIO_EXPIRADO");
                return new Resultado(410, "CODIGO_EXPIRADO");
            } catch (JWTVerificationException | IllegalArgumentException ex) {
                registrar(null, "DESCONOCIDO", "VERIFICACION_MFA", "RECHAZADO", "DESAFIO_INVALIDO");
                return new Resultado(401, "DESAFIO_INVALIDO");
            }
            int idUsuario = Integer.parseInt(referencia.getSubject());
            int idCodigo = referencia.getClaim("codigo").asInt();
            return bitacora.transaccion(bd, conexion -> {
                Usuario usuario = usuarios.buscarPorId(conexion, idUsuario);
                CodigoDAO.Registro registro = codigos.buscarParaActualizar(conexion, idCodigo, idUsuario);
                Resultado error = comprobarRegistro(registro);
                if (usuario == null) { error = new Resultado(401, "DESAFIO_INVALIDO"); }
                if (error != null) {
                    bitacora.registrar(conexion, usuario == null ? null : usuario.getId(),
                            usuario == null ? "DESCONOCIDO" : usuario.getUsername(),
                            "VERIFICACION_MFA", "RECHAZADO", error.contenido);
                    return error;
                }
                if (!HashContrasena.verificar(codigo, registro.hash, registro.sal)) {
                    codigos.registrarIntento(conexion, idCodigo);
                    boolean agotado = registro.intentos + 1 >= configuracion.getCodigoIntentos();
                    if (agotado) { codigos.marcarUsado(conexion, idCodigo); }
                    String detalle = agotado ? "INTENTOS_AGOTADOS" : "CODIGO_INCORRECTO";
                    bitacora.registrar(conexion, usuario.getId(), usuario.getUsername(),
                            "VERIFICACION_MFA", "RECHAZADO", detalle);
                    return new Resultado(agotado ? 423 : 422, detalle);
                }
                codigos.marcarUsado(conexion, idCodigo);
                String token = jwt.emitirAcceso(usuario, configuracion.getTokenMinutos());
                bitacora.registrar(conexion, usuario.getId(), usuario.getUsername(),
                        "INICIO_SESION", "EXITO", "MFA_COMPLETADO");
                return new Resultado(200, token, usuario, jwt.verificarAcceso(token).getExpiresAt().getTime());
            });
        } finally {
            Arrays.fill(codigo, '\0');
        }
    }

    public SesionActiva validarAcceso(String token) throws SQLException {
        if (token == null || token.isEmpty() || token.length() > 4096) {
            throw new SecurityException("TOKEN_INVALIDO");
        }
        DecodedJWT acceso;
        try {
            acceso = jwt.verificarAcceso(token);
        } catch (TokenExpiredException ex) {
            throw new SecurityException("TOKEN_EXPIRADO");
        } catch (JWTVerificationException | IllegalArgumentException ex) {
            throw new SecurityException("TOKEN_INVALIDO");
        }
        String jti = acceso.getId();
        int idUsuario = Integer.parseInt(acceso.getSubject());
        String username = acceso.getClaim("username").asString();
        String rol = acceso.getClaim("rol").asString();
        long expiracion = acceso.getExpiresAt().getTime();
        try (Connection conexion = bd.obtenerConexion()) {
            if (tokensRevocados.estaRevocado(conexion, jti)) {
                throw new SecurityException("TOKEN_REVOCADO");
            }
        }
        return new SesionActiva(idUsuario, username, rol, jti, expiracion);
    }

    public Resultado cerrarSesion(String token) throws SQLException {
        if (token == null || token.isEmpty() || token.length() > 4096) {
            return new Resultado(400, "DATOS_INVALIDOS");
        }
        DecodedJWT acceso;
        try {
            acceso = jwt.verificarAcceso(token);
        } catch (TokenExpiredException ex) {
            registrar(null, "DESCONOCIDO", "CIERRE_SESION", "RECHAZADO", "TOKEN_EXPIRADO");
            return new Resultado(401, "TOKEN_EXPIRADO");
        } catch (JWTVerificationException | IllegalArgumentException ex) {
            registrar(null, "DESCONOCIDO", "CIERRE_SESION", "RECHAZADO", "TOKEN_INVALIDO");
            return new Resultado(401, "TOKEN_INVALIDO");
        }
        int idUsuario = Integer.parseInt(acceso.getSubject());
        String username = acceso.getClaim("username").asString();
        String jti = acceso.getId();
        long expiracion = acceso.getExpiresAt().getTime();
        return bitacora.transaccion(bd, conexion -> {
            if (!tokensRevocados.revocar(conexion, jti, idUsuario, expiracion)) {
                bitacora.registrar(conexion, idUsuario, username,
                        "CIERRE_SESION", "RECHAZADO", "TOKEN_REVOCADO");
                return new Resultado(401, "TOKEN_REVOCADO");
            }
            bitacora.registrar(conexion, idUsuario, username,
                    "CIERRE_SESION", "EXITO", "SESION_CERRADA");
            return new Resultado(200, "SESION_CERRADA");
        });
    }

    private Resultado comprobarRegistro(CodigoDAO.Registro registro) {
        if (registro == null) { return new Resultado(401, "DESAFIO_INVALIDO"); }
        if (registro.intentos >= configuracion.getCodigoIntentos()) {
            return new Resultado(423, "INTENTOS_AGOTADOS");
        }
        if (registro.usado) { return new Resultado(409, "CODIGO_UTILIZADO"); }
        if (registro.expiracion <= System.currentTimeMillis()) {
            return new Resultado(410, "CODIGO_EXPIRADO");
        }
        return null;
    }

    private void registrar(Usuario usuario, String actor, String accion, String resultado, String detalle)
            throws SQLException {
        bitacora.transaccion(bd, conexion -> {
            bitacora.registrar(conexion, usuario == null ? null : usuario.getId(), actor, accion, resultado, detalle);
            return null;
        });
    }

    public static final class Resultado {
        public final int estado;
        public final String contenido;
        public final Usuario usuario;
        public final long expiracion;

        private Resultado(int estado, String contenido) {
            this(estado, contenido, null, 0);
        }

        private Resultado(int estado, String contenido, Usuario usuario, long expiracion) {
            this.estado = estado;
            this.contenido = contenido;
            this.usuario = usuario;
            this.expiracion = expiracion;
        }
    }

    public static final class SesionActiva {
        public final int idUsuario;
        public final String username;
        public final String rol;
        public final String jti;
        public final long expiracion;

        private SesionActiva(int idUsuario, String username, String rol, String jti, long expiracion) {
            this.idUsuario = idUsuario;
            this.username = username;
            this.rol = rol;
            this.jti = jti;
            this.expiracion = expiracion;
        }
    }
}
