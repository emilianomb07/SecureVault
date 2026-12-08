package securevault.servidor.seguridad;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.interfaces.JWTVerifier;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import securevault.servidor.dominio.Usuario;

public final class JwtUtil {

    private final Algorithm algoritmo;
    private final JWTVerifier desafios;
    private final JWTVerifier accesos;

    public JwtUtil(byte[] secreto) {
        if (secreto.length < 32) { throw new IllegalArgumentException("El secreto JWT requiere al menos 32 bytes."); }
        algoritmo = Algorithm.HMAC256(secreto);
        desafios = verificador("DESAFIO_MFA", "securevault-mfa");
        accesos = verificador("ACCESO", "securevault-acceso");
    }

    private JWTVerifier verificador(String tipo, String audiencia) {
        return JWT.require(algoritmo).withIssuer("SecureVault").withAudience(audiencia)
                .withClaim("tipo", tipo).withClaimPresence("sub").withClaimPresence("exp")
                .withClaimPresence("iat").withClaimPresence("jti").build();
    }

    public String emitirDesafio(int usuario, int codigo, long expiracion) {
        return JWT.create().withIssuer("SecureVault").withAudience("securevault-mfa")
                .withSubject(Integer.toString(usuario)).withJWTId(UUID.randomUUID().toString())
                .withClaim("tipo", "DESAFIO_MFA").withClaim("codigo", codigo)
                .withIssuedAt(Date.from(Instant.now())).withExpiresAt(new Date(expiracion)).sign(algoritmo);
    }

    public DecodedJWT verificarDesafio(String token) {
        DecodedJWT jwt = desafios.verify(token);
        if (jwt.getClaim("codigo").asInt() == null || jwt.getClaim("codigo").asInt() <= 0
                || Integer.parseInt(jwt.getSubject()) <= 0) {
            throw new IllegalArgumentException("Desafio invalido.");
        }
        return jwt;
    }

    public String emitirAcceso(Usuario usuario, int minutos) {
        return JWT.create().withIssuer("SecureVault").withAudience("securevault-acceso")
                .withSubject(Integer.toString(usuario.getId())).withJWTId(UUID.randomUUID().toString())
                .withClaim("tipo", "ACCESO").withClaim("username", usuario.getUsername())
                .withClaim("rol", usuario.getRol()).withIssuedAt(Date.from(Instant.now()))
                .withExpiresAt(Date.from(Instant.now().plusSeconds(minutos * 60L))).sign(algoritmo);
    }

    public DecodedJWT verificarAcceso(String token) {
        DecodedJWT jwt = accesos.verify(token);
        String rol = jwt.getClaim("rol").asString();
        if (Integer.parseInt(jwt.getSubject()) <= 0 || jwt.getClaim("username").asString() == null
                || !("OPERADOR".equals(rol) || "AUTORIZADOR".equals(rol) || "AUDITOR".equals(rol))) {
            throw new IllegalArgumentException("Token de acceso invalido.");
        }
        return jwt;
    }
}
