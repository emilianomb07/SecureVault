package securevault.cliente.modelo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import securevault.cliente.modelo.pojo.RegistroBitacora;
import securevault.cliente.protocolo.DatosBitacora;
import securevault.servidor.protocolo.Mensaje;
import securevault.servidor.protocolo.CifradoHibrido;

public final class ConsultaBitacoraTest {

    private static int pruebas;

    private ConsultaBitacoraTest() { }

    public static void main(String[] args) throws Exception {
        securevault.servidor.dominio.RegistroBitacora origen = new securevault.servidor.dominio.RegistroBitacora(
                3000000000L, "fecha alterada", null, "Usuario | á", "CONSULTA", "ORDEN:42", "ERROR",
                "Detalle | completo\nSegunda línea", "hash alterado", "");
        List<securevault.servidor.dominio.RegistroBitacora> registros = Collections.singletonList(origen);
        byte[] contenido = securevault.servidor.protocolo.DatosBitacora.codificar(registros, 65536);
        List<RegistroBitacora> lista = DatosBitacora.leerLista(contenido);
        RegistroBitacora r = lista.get(0);
        comprobar(r.getIdEvento() == 3000000000L && r.getIdUsuario() == null, "Se perdio el ID largo o usuario nulo.");
        comprobar(r.getUsernameActor().equals(origen.getUsernameActor()) && r.getDetalle().equals(origen.getDetalle()),
                "Se alteraron Unicode, separadores o saltos de linea.");
        comprobar(r.getFechaEvento().equals("fecha alterada") && r.getHashAnterior().equals("hash alterado")
                && r.getHashActual().isEmpty(), "La consulta rechazo evidencia alterada sin ejecutar auditoria.");
        try { lista.clear(); throw new AssertionError("La lista es mutable."); }
        catch (UnsupportedOperationException ex) { pruebas++; }
        comprobar(DatosBitacora.leerLista(securevault.servidor.protocolo.DatosBitacora.codificar(
                Collections.emptyList(), 65536)).isEmpty(), "La bitacora vacia produjo error.");
        String unicode = String.join("", Collections.nCopies(500, "\uD83D\uDD12"));
        securevault.servidor.dominio.RegistroBitacora completo = new securevault.servidor.dominio.RegistroBitacora(
                1, "fecha", null, "actor", "accion", "recurso", "resultado", unicode, "", "");
        comprobar(DatosBitacora.leerLista(securevault.servidor.protocolo.DatosBitacora.codificar(
                Collections.singletonList(completo), 65536)).get(0).getDetalle().equals(unicode),
                "Se perdieron caracteres UTF-8 de cuatro bytes dentro del limite de la BD.");
        for (String token : new String[] {"token", "sesión | de prueba"}) {
            comprobar(securevault.servidor.protocolo.DatosBitacora.leerToken(DatosBitacora.codificarConsulta(token)).equals(token),
                    "El contrato de solicitud no coincide.");
        }
        for (byte[] solicitud : new byte[][] {new byte[0], "%%%".getBytes(StandardCharsets.US_ASCII),
                "YQ==|Yg==".getBytes(StandardCharsets.US_ASCII), Base64.getEncoder().encode(new byte[] {(byte) 0xc3}),
                Base64.getEncoder().encode(new byte[4097])}) {
            try { securevault.servidor.protocolo.DatosBitacora.leerToken(solicitud); throw new AssertionError("Solicitud invalida aceptada."); }
            catch (IOException ex) { pruebas++; }
        }
        String texto = new String(contenido, StandardCharsets.US_ASCII);
        String fila = texto.substring(texto.indexOf('|') + 1);
        for (String malformada : new String[] {"", "%%%", b64("2") + "|" + fila, b64("1") + "|" + fila + "|",
                b64("0") + "|" + fila, b64("2147483647"), b64("-1"), b64("2") + "|" + fila + "|" + fila,
                b64("1") + "|" + b64("YQ==|Yg==")}) {
            rechazar(malformada.getBytes(StandardCharsets.US_ASCII));
        }
        String[] campos = new String(Base64.getDecoder().decode(fila), StandardCharsets.US_ASCII).split("\\|", -1);
        campos[2] = b64("-1");
        rechazar((b64("1") + "|" + b64(String.join("|", campos))).getBytes(StandardCharsets.US_ASCII));
        rechazar(new byte[] {(byte) 0xc3});
        probarLimite(registros, contenido);
        System.out.println("Pruebas de consulta de bitacora superadas: " + pruebas + ".");
    }

    private static void probarLimite(List<securevault.servidor.dominio.RegistroBitacora> registros, byte[] contenido) throws Exception {
        byte[] llave = new byte[16];
        int tamano;
        try (Mensaje solicitud = Mensaje.solicitud("CONSULTAR_BITACORA", new byte[0]);
             Mensaje respuesta = solicitud.responder(200, contenido)) {
            tamano = CifradoHibrido.cifrarRespuesta(respuesta.codificar(), llave).length;
        }
        comprobar(securevault.servidor.protocolo.DatosBitacora.cabeEnRespuesta(contenido.length, tamano),
                "Se rechazo una respuesta que cabe exactamente.");
        comprobar(!securevault.servidor.protocolo.DatosBitacora.cabeEnRespuesta(contenido.length, tamano - 1),
                "No se incluyeron los sobres y el cifrado en el limite.");
        comprobar(Arrays.equals(contenido, securevault.servidor.protocolo.DatosBitacora.codificar(registros, tamano)),
                "El limite exacto altero los registros.");
        try {
            securevault.servidor.protocolo.DatosBitacora.codificar(registros, tamano - 1);
            throw new AssertionError("Se devolvio una lista parcial por exceso de tamano.");
        } catch (IOException ex) { pruebas++; }
        comprobar(!securevault.servidor.protocolo.DatosBitacora.cabeEnRespuesta(Long.MAX_VALUE, Integer.MAX_VALUE),
                "El calculo del limite se desbordo.");
    }

    private static String b64(String texto) { return Base64.getEncoder().encodeToString(texto.getBytes(StandardCharsets.UTF_8)); }

    private static void rechazar(byte[] contenido) throws Exception {
        try { DatosBitacora.leerLista(contenido); throw new AssertionError("Se acepto una lista mal formada."); }
        catch (IOException ex) { pruebas++; }
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) { throw new AssertionError(mensaje); }
        pruebas++;
    }
}
