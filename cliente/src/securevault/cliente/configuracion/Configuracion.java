package securevault.cliente.configuracion;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

public final class Configuracion {

    private final String proxyHost;
    private final int proxyPuerto;
    private final int tiempoConexionMs;
    private final int tiempoRespuestaMs;
    private final int tramaMaximoBytes;
    private final Path llavePublicaServidor;
    private final Path llavePrivadaUsuario;

    private Configuracion(Properties propiedades, Path directorio) {
        proxyHost = obligatoria(propiedades, "proxy.host");
        proxyPuerto = entero(propiedades, "proxy.puerto", 65535);
        tiempoConexionMs = entero(propiedades, "tiempo.conexion.ms", Integer.MAX_VALUE);
        tiempoRespuestaMs = entero(propiedades, "tiempo.respuesta.ms", Integer.MAX_VALUE);
        tramaMaximoBytes = entero(propiedades, "trama.maximo.bytes", 16777216);
        llavePublicaServidor = directorio.resolve(obligatoria(propiedades,
                "llave.publica.servidor.ruta")).normalize();
        String privada = propiedades.getProperty("llave.privada.usuario.ruta", "").trim();
        llavePrivadaUsuario = privada.isEmpty() ? null : directorio.resolve(privada).normalize();
    }

    public static Configuracion cargar() throws IOException {
        return cargar(Paths.get("cliente.properties.local"));
    }

    public static Configuracion cargar(Path ruta) throws IOException {
        Properties propiedades = new Properties();
        try (InputStream entrada = Files.newInputStream(ruta)) {
            propiedades.load(entrada);
        }
        return new Configuracion(propiedades, ruta.toAbsolutePath().getParent());
    }

    public String getProxyHost() { return proxyHost; }
    public int getProxyPuerto() { return proxyPuerto; }
    public int getTiempoConexionMs() { return tiempoConexionMs; }
    public int getTiempoRespuestaMs() { return tiempoRespuestaMs; }
    public int getTramaMaximoBytes() { return tramaMaximoBytes; }
    public Path getLlavePublicaServidor() { return llavePublicaServidor; }
    public Path getLlavePrivadaUsuario() {
        if (llavePrivadaUsuario == null) {
            throw new IllegalStateException("Falta configurar la llave privada del usuario.");
        }
        return llavePrivadaUsuario;
    }

    private static String obligatoria(Properties propiedades, String nombre) {
        String valor = propiedades.getProperty(nombre, "").trim();
        if (valor.isEmpty()) {
            throw new IllegalStateException("Falta la propiedad: " + nombre);
        }
        return valor;
    }

    private static int entero(Properties propiedades, String nombre, int maximo) {
        try {
            int valor = Integer.parseInt(obligatoria(propiedades, nombre));
            if (valor > 0 && valor <= maximo) {
                return valor;
            }
        } catch (NumberFormatException ex) {
            throw new IllegalStateException("Propiedad numerica invalida: " + nombre, ex);
        }
        throw new IllegalStateException("Propiedad fuera de rango: " + nombre);
    }
}
