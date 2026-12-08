package securevault.cliente.protocolo;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import securevault.cliente.modelo.pojo.RegistroBitacora;
import securevault.cliente.modelo.pojo.ResultadoAuditoria;

public final class DatosBitacora {

    private DatosBitacora() { }

    public static byte[] codificarConsulta(String token) {
        if (token == null || token.trim().isEmpty() || token.getBytes(StandardCharsets.UTF_8).length > 4096) {
            throw new IllegalArgumentException("La sesión no es válida.");
        }
        return Base64.getEncoder().encode(token.getBytes(StandardCharsets.UTF_8));
    }

    public static List<RegistroBitacora> leerLista(byte[] contenido) throws IOException {
        List<RegistroBitacora> registros = new ArrayList<>();
        long anterior = 0;
        for (String[] fila : filas(contenido, 10)) {
            RegistroBitacora registro = registro(fila);
            if (registro.getIdEvento() <= anterior) { throw new IOException("Orden de registros inválido."); }
            registros.add(registro);
            anterior = registro.getIdEvento();
        }
        return Collections.unmodifiableList(registros);
    }

    public static List<ResultadoAuditoria> leerAuditoria(byte[] contenido) throws IOException {
        List<ResultadoAuditoria> resultados = new ArrayList<>();
        long anterior = 0;
        try {
            for (String[] fila : filas(contenido, 12)) {
                RegistroBitacora registro = registro(fila);
                if (registro.getIdEvento() <= anterior) { throw new IOException("Orden de registros inválido."); }
                String estado = texto(fila[10], 16);
                if (!"VALIDO".equals(estado) && !"INVALIDO".equals(estado)) { throw new IOException("Estado de auditoría inválido."); }
                resultados.add(new ResultadoAuditoria(registro, "VALIDO".equals(estado), texto(fila[11], 1200)));
                anterior = registro.getIdEvento();
            }
            return Collections.unmodifiableList(resultados);
        } catch (IllegalArgumentException ex) { throw new IOException("Resultado de auditoría inválido.", ex); }
    }

    private static RegistroBitacora registro(String[] r) throws IOException {
        try {
            String usuario = texto(r[2], 16);
            return new RegistroBitacora(Long.parseLong(texto(r[0], 32)), texto(r[1], 120),
                    usuario.isEmpty() ? null : Integer.valueOf(usuario), texto(r[3], 200), texto(r[4], 240),
                    texto(r[5], 320), texto(r[6], 120), texto(r[7], 2000), texto(r[8], 256), texto(r[9], 256));
        } catch (IllegalArgumentException ex) { throw new IOException("Registro de bitácora inválido.", ex); }
    }

    private static List<String[]> filas(byte[] contenido, int numeroCampos) throws IOException {
        if (contenido == null || contenido.length == 0 || contenido.length > 16777216) {
            throw new IOException("Respuesta de bitácora inválida.");
        }
        try {
            String respuesta = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(contenido)).toString();
            int separador = respuesta.indexOf('|');
            int cantidad = Integer.parseInt(texto(separador < 0 ? respuesta : respuesta.substring(0, separador), 16));
            if (cantidad < 0 || cantidad > contenido.length / 16) { throw new IOException("Cantidad de registros inválida."); }
            String[] campos = respuesta.split("\\|", cantidad + 2);
            if (campos.length != cantidad + 1) { throw new IOException("Bitácora incompleta o con campos adicionales."); }
            List<String[]> registros = new ArrayList<>();
            for (int i = 1; i < campos.length; i++) {
                String[] r = texto(campos[i], 8192).split("\\|", numeroCampos + 1);
                if (r.length != numeroCampos) { throw new IOException("Registro de bitácora incompleto."); }
                registros.add(r);
            }
            return Collections.unmodifiableList(registros);
        } catch (IllegalArgumentException ex) { throw new IOException("Respuesta de bitácora inválida.", ex); }
    }

    private static String texto(String campo, int maximoBytes) throws IOException {
        if (campo.length() > ((maximoBytes + 2) / 3) * 4) { throw new IOException("Campo de bitácora demasiado largo."); }
        byte[] datos = Base64.getDecoder().decode(campo);
        try {
            if (datos.length > maximoBytes) { throw new IOException("Campo de bitácora demasiado largo."); }
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(datos)).toString();
        } finally { Arrays.fill(datos, (byte) 0); }
    }
}
