package securevault.cliente.modelo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import securevault.servidor.dominio.RegistroBitacora;
import securevault.servidor.dominio.ResultadoAuditoria;
import securevault.servidor.protocolo.DatosBitacora;
import securevault.servidor.protocolo.Mensaje;
import securevault.servidor.protocolo.CifradoHibrido;
import securevault.servidor.seguridad.Bitacora;

public final class AuditoriaBitacoraTest {

    private static int pruebas;

    private AuditoriaBitacoraTest() { }

    public static void main(String[] args) throws Exception {
        RegistroBitacora primero = registro(2, String.format("%064d", 0), "Inicio | á\nSegunda línea");
        RegistroBitacora segundo = registro(5, primero.getHashActual(), "Segundo");
        RegistroBitacora tercero = registro(3000000000L, segundo.getHashActual(), "Tercero");
        comprobar(Bitacora.validar(Collections.emptyList()).isEmpty(), "La cadena vacia produjo un registro ficticio.");
        List<ResultadoAuditoria> integra = Bitacora.validar(Arrays.asList(primero, segundo, tercero));
        comprobar(integra.stream().allMatch(ResultadoAuditoria::esValido), "La cadena valida con saltos de ID fue rechazada.");
        try { integra.clear(); throw new AssertionError("El resultado es mutable."); }
        catch (UnsupportedOperationException ex) { pruebas++; }

        RegistroBitacora contenido = cambiar(segundo, "Alterado", segundo.getHashAnterior(), segundo.getHashActual());
        List<ResultadoAuditoria> alterada = Bitacora.validar(Arrays.asList(primero, contenido, tercero));
        comprobar(alterada.get(0).esValido() && !alterada.get(1).esValido() && alterada.get(2).esValido(),
                "No se localizo la alteracion del contenido por registro.");
        comprobar(alterada.get(1).getMotivo().contains("contenido") && alterada.get(1).getRegistro().getDetalle().equals("Alterado"),
                "No se conservo la evidencia y su motivo.");

        RegistroBitacora hash = cambiar(segundo, segundo.getDetalle(), segundo.getHashAnterior(), String.join("", Collections.nCopies(64, "a")));
        List<ResultadoAuditoria> hashAlterado = Bitacora.validar(Arrays.asList(primero, hash, tercero));
        comprobar(!hashAlterado.get(1).esValido() && !hashAlterado.get(2).esValido()
                && hashAlterado.get(2).getMotivo().contains("enlace"), "No se detecto el hash almacenado alterado y su enlace siguiente.");

        RegistroBitacora recalculado = registro(5, primero.getHashActual(), "Alterado y recalculado");
        List<ResultadoAuditoria> ruptura = Bitacora.validar(Arrays.asList(primero, recalculado, tercero));
        comprobar(ruptura.get(1).esValido() && !ruptura.get(2).esValido(), "No se detecto la ruptura tras recalcular un hash.");
        RegistroBitacora inicioIncorrecto = registro(1, "hash inicial incorrecto", "Inicio");
        comprobar(!Bitacora.validar(Collections.singletonList(inicioIncorrecto)).get(0).esValido(),
                "Se acepto una cadena sin el valor inicial.");
        RegistroBitacora ambos = cambiar(segundo, "Alterado", "enlace incorrecto", segundo.getHashActual());
        String motivo = Bitacora.validar(Arrays.asList(primero, ambos)).get(1).getMotivo();
        comprobar(motivo.contains("contenido") && motivo.contains("enlace"), "No se informaron ambos problemas.");
        comprobar(segundo.getDetalle().equals("Segundo") && tercero.getHashAnterior().equals(segundo.getHashActual()),
                "Validar modifico los registros originales.");
        for (List<RegistroBitacora> desordenada : Arrays.asList(Arrays.asList(segundo, primero), Arrays.asList(primero, primero))) {
            try { Bitacora.validar(desordenada); throw new AssertionError("Se aceptaron IDs duplicados o fuera de orden."); }
            catch (IllegalArgumentException ex) { pruebas++; }
        }
        probarContrato(alterada);
        System.out.println("Pruebas de auditoria de bitacora superadas: " + pruebas + ".");
    }

    private static void probarContrato(List<ResultadoAuditoria> resultados) throws Exception {
        byte[] contenido = DatosBitacora.codificarAuditoria(resultados, 65536);
        List<securevault.cliente.modelo.pojo.ResultadoAuditoria> cliente = securevault.cliente.protocolo.DatosBitacora.leerAuditoria(contenido);
        comprobar(cliente.size() == 3 && cliente.get(0).esValido() && !cliente.get(1).esValido() && cliente.get(2).esValido(),
                "Cliente y servidor discrepan en el resultado por registro.");
        comprobar(cliente.get(0).getRegistro().getIdUsuario() == null
                && cliente.get(0).getRegistro().getDetalle().equals(resultados.get(0).getRegistro().getDetalle())
                && cliente.get(1).getMotivo().equals(resultados.get(1).getMotivo())
                && cliente.get(2).getRegistro().getIdEvento() == 3000000000L, "El contrato altero los datos revisados.");
        comprobar(securevault.cliente.protocolo.DatosBitacora.leerAuditoria(DatosBitacora.codificarAuditoria(
                Collections.emptyList(), 65536)).isEmpty(), "La auditoria vacia no se pudo interpretar.");
        String[] filas = new String(contenido, StandardCharsets.US_ASCII).split("\\|", -1);
        String[] campos = new String(Base64.getDecoder().decode(filas[1]), StandardCharsets.UTF_8).split("\\|", -1);
        for (String[] estado : new String[][] {{"DESCONOCIDO", ""}, {"VALIDO", "Motivo inesperado"}, {"INVALIDO", ""}}) {
            String[] modificados = campos.clone(); modificados[10] = b64(estado[0]); modificados[11] = b64(estado[1]);
            rechazar((b64("1") + "|" + b64(String.join("|", modificados))).getBytes(StandardCharsets.US_ASCII));
        }
        rechazar((new String(contenido, StandardCharsets.US_ASCII) + "|").getBytes(StandardCharsets.US_ASCII));
        rechazar(DatosBitacora.codificar(Collections.singletonList(resultados.get(0).getRegistro()), 65536));
        try {
            securevault.cliente.protocolo.DatosBitacora.leerLista(contenido);
            throw new AssertionError("La consulta interpreto resultados como registros sin validar.");
        } catch (IOException ex) { pruebas++; }
        int tamano;
        try (Mensaje solicitud = Mensaje.solicitud("VALIDAR_BITACORA", new byte[0]);
             Mensaje respuesta = solicitud.responder(200, contenido)) {
            tamano = CifradoHibrido.cifrarRespuesta(respuesta.codificar(), new byte[16]).length;
        }
        comprobar(DatosBitacora.cabeEnRespuesta(contenido.length, tamano, "VALIDAR_BITACORA")
                && !DatosBitacora.cabeEnRespuesta(contenido.length, tamano - 1, "VALIDAR_BITACORA"),
                "El limite no corresponde al paquete cifrado de auditoria.");
        comprobar(Arrays.equals(DatosBitacora.codificarAuditoria(resultados, tamano), contenido), "Se rechazo el limite exacto.");
        try { DatosBitacora.codificarAuditoria(resultados, tamano - 1); throw new AssertionError("Se permitio un resultado excesivo o parcial."); }
        catch (IOException ex) { pruebas++; }
    }

    private static RegistroBitacora registro(long id, String anterior, String detalle) {
        String fecha = "2026-12-08T00:00:00Z";
        String hash = Bitacora.calcularHash(fecha, null, "actor", "ACCION", "RECURSO", "EXITO", detalle, anterior);
        return new RegistroBitacora(id, fecha, null, "actor", "ACCION", "RECURSO", "EXITO", detalle, anterior, hash);
    }

    private static RegistroBitacora cambiar(RegistroBitacora r, String detalle, String anterior, String actual) {
        return new RegistroBitacora(r.getIdEvento(), r.getFechaEvento(), r.getIdUsuario(), r.getUsernameActor(), r.getAccion(),
                r.getRecurso(), r.getResultado(), detalle, anterior, actual);
    }

    private static String b64(String texto) { return Base64.getEncoder().encodeToString(texto.getBytes(StandardCharsets.UTF_8)); }

    private static void rechazar(byte[] contenido) throws Exception {
        try { securevault.cliente.protocolo.DatosBitacora.leerAuditoria(contenido); throw new AssertionError("Se acepto una auditoria mal formada."); }
        catch (IOException ex) { pruebas++; }
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) { throw new AssertionError(mensaje); }
        pruebas++;
    }
}
