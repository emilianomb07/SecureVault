package securevault.servidor.operaciones;

import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import securevault.servidor.dominio.Usuario;
import securevault.servidor.protocolo.DatosSesion;
import securevault.servidor.protocolo.Mensaje;
import securevault.servidor.seguridad.JwtUtil;

public final class RevocacionSesionTest {

    private RevocacionSesionTest() {
    }

    public static void main(String[] args) throws Exception {
        byte[] secreto = new byte[32];
        new SecureRandom().nextBytes(secreto);
        JwtUtil jwt = new JwtUtil(secreto);
        Usuario operador = new Usuario(1, "operador01", "op@correo.com", "OPERADOR", "h", "s");

        pruebaEmitirYVerificarAcceso(jwt, operador);
        pruebaCodificarYLeerAccesoConPipe(jwt, operador);
        pruebaRechazaDesafioComoAcceso(jwt, operador);
        pruebaRechazaFirmaAlterada(jwt, operador);
        pruebaDespachadorRechazaTokenVacioYExcesivo();

        System.out.println("Pruebas de cierre de sesion y autorizacion superadas: 5.");
    }

    private static void pruebaCodificarYLeerAccesoConPipe(JwtUtil jwt, Usuario operador) throws Exception {
        String token = jwt.emitirAcceso(operador, 4);
        long exp = jwt.verificarAcceso(token).getExpiresAt().getTime();
        byte[] codificado = DatosSesion.codificarAcceso(token, operador.getId(), operador.getUsername(), operador.getRol(), exp);
        String texto = new String(codificado, StandardCharsets.UTF_8);
        comprobar(texto.split("\\|", -1).length == 5, "DatosSesion.codificarAcceso debe usar 5 campos separados por |");
        DatosSesion.Acceso acceso = DatosSesion.leerAcceso(codificado);
        comprobar(token.equals(acceso.token), "El token decodificado debe coincidir");
        comprobar(acceso.usuario == 1 && "operador01".equals(acceso.username)
                && "OPERADOR".equals(acceso.rol) && acceso.expiracion == exp,
                "Los campos de Acceso deben coincidir");
    }

    private static void pruebaEmitirYVerificarAcceso(JwtUtil jwt, Usuario operador) {
        String token = jwt.emitirAcceso(operador, 4);
        DecodedJWT decodificado = jwt.verificarAcceso(token);
        comprobar("1".equals(decodificado.getSubject()), "El sub debe coincidir con idUsuario");
        comprobar("operador01".equals(decodificado.getClaim("username").asString()), "El username debe coincidir");
        comprobar("OPERADOR".equals(decodificado.getClaim("rol").asString()), "El rol debe coincidir");
        comprobar(decodificado.getId() != null && !decodificado.getId().isEmpty(), "El jti debe existir");
    }

    private static void pruebaRechazaDesafioComoAcceso(JwtUtil jwt, Usuario operador) {
        long expiracion = Instant.now().plusSeconds(300).toEpochMilli();
        String desafio = jwt.emitirDesafio(operador.getId(), 10, expiracion);
        boolean rechazado = false;
        try {
            jwt.verificarAcceso(desafio);
        } catch (JWTVerificationException | IllegalArgumentException ex) {
            rechazado = true;
        }
        comprobar(rechazado, "Un JWT de DESAFIO_MFA nunca debe aceptarse como token de ACCESO");
    }

    private static void pruebaRechazaFirmaAlterada(JwtUtil jwt, Usuario operador) {
        String token = jwt.emitirAcceso(operador, 4);
        int ultimo = token.length() - 1;
        char alterado = token.charAt(ultimo) == 'A' ? 'B' : 'A';
        String falsificado = token.substring(0, ultimo) + alterado;
        boolean rechazado = false;
        try {
            jwt.verificarAcceso(falsificado);
        } catch (JWTVerificationException ex) {
            rechazado = true;
        }
        comprobar(rechazado, "Un JWT con firma alterada debe ser rechazado");
    }

    private static void pruebaDespachadorRechazaTokenVacioYExcesivo() {
        Despachador despachador = new Despachador(null, null);
        try (Mensaje vacio = Mensaje.solicitud("CERRAR_SESION", new byte[0]);
                Mensaje respVacio = despachador.atender(vacio)) {
            comprobar(respVacio.getEstado() == 400, "CERRAR_SESION sin token debe responder 400");
            comprobar("DATOS_INVALIDOS".equals(new String(respVacio.getDatos(), StandardCharsets.UTF_8)),
                    "El detalle debe ser DATOS_INVALIDOS");
        }
        try (Mensaje gigante = Mensaje.solicitud("CERRAR_SESION", new byte[5000]);
                Mensaje respGigante = despachador.atender(gigante)) {
            comprobar(respGigante.getEstado() == 400, "CERRAR_SESION con token > 4096B debe responder 400");
        }
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) {
            throw new AssertionError("Fallo de prueba: " + mensaje);
        }
    }
}
