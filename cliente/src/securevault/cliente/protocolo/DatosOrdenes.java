package securevault.cliente.protocolo;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import securevault.cliente.modelo.pojo.DocumentoAdjunto;
import securevault.cliente.modelo.pojo.OrdenRegistro;

public final class DatosOrdenes {

    private DatosOrdenes() { }

    public static byte[] codificarRegistro(String token, OrdenRegistro orden, long fecha, String firma) {
        if (token == null || token.isEmpty() || token.length() > 4096 || orden == null
                || fecha <= 0 || firma == null || firma.isEmpty()) {
            throw new IllegalArgumentException("No se pudo preparar el registro de la orden.");
        }
        List<String> campos = new ArrayList<>();
        campos.add(base64(token));
        campos.add(base64(orden.getMonto()));
        campos.add(base64(orden.getBeneficiario()));
        campos.add(base64(orden.getDescripcion()));
        campos.add(base64(Long.toString(fecha)));
        campos.add(base64(firma));
        campos.add(base64(Integer.toString(orden.getDocumentos().size())));
        for (DocumentoAdjunto documento : orden.getDocumentos()) {
            byte[] contenido = documento.getContenido();
            try {
                String elemento = base64(documento.getNombre()) + "|" + base64(documento.getTipo())
                        + "|" + Base64.getEncoder().encodeToString(contenido);
                campos.add(base64(elemento));
            } finally { Arrays.fill(contenido, (byte) 0); }
        }
        return String.join("|", campos).getBytes(StandardCharsets.UTF_8);
    }

    private static String base64(String texto) {
        return Base64.getEncoder().encodeToString(texto.getBytes(StandardCharsets.UTF_8));
    }
}
