package securevault.proxy.configuracion;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

public final class Configuracion {

    public static final String ARCHIVO_POR_DEFECTO = "proxy.properties.local";
    public static final String ARCHIVO_ENV_POR_DEFECTO = ".env";
    private static final int LONGITUD_MINIMA_PSK = 32;

    private final int puerto;
    private final String servidorIp;
    private final int servidorPuerto;
    private final int tramaMaximoBytes;
    private final int limitePeticionesPorSegundo;
    private final int tiempoEsperaClienteMs;
    private final int tiempoEsperaServidorMs;
    private final String accessKeyId;
    private final byte[] psk;

    private Configuracion(
            int puerto,
            String servidorIp,
            int servidorPuerto,
            int tramaMaximoBytes,
            int limitePeticionesPorSegundo,
            int tiempoEsperaClienteMs,
            int tiempoEsperaServidorMs,
            String accessKeyId,
            byte[] psk) {
        this.puerto = puerto;
        this.servidorIp = servidorIp;
        this.servidorPuerto = servidorPuerto;
        this.tramaMaximoBytes = tramaMaximoBytes;
        this.limitePeticionesPorSegundo = limitePeticionesPorSegundo;
        this.tiempoEsperaClienteMs = tiempoEsperaClienteMs;
        this.tiempoEsperaServidorMs = tiempoEsperaServidorMs;
        this.accessKeyId = accessKeyId;
        this.psk = psk;
    }

    public static Configuracion cargar() {
        return cargar(Paths.get(ARCHIVO_POR_DEFECTO));
    }

    public static Configuracion cargar(Path rutaArchivo) {
        if (rutaArchivo == null || !Files.isRegularFile(rutaArchivo)) {
            throw new IllegalStateException(
                    "No se encontro el archivo de configuracion: " + rutaArchivo
                    + ". Copia proxy.properties.example como " + ARCHIVO_POR_DEFECTO + ".");
        }

        Properties props = new Properties();
        try (InputStream entrada = Files.newInputStream(rutaArchivo)) {
            props.load(entrada);
        } catch (IOException ex) {
            throw new IllegalStateException(
                    "No se pudo leer el archivo de configuracion: " + rutaArchivo, ex);
        }

        Path directorioBase = rutaArchivo.toAbsolutePath().getParent();
        Path rutaEnv = directorioBase != null
                ? directorioBase.resolve(ARCHIVO_ENV_POR_DEFECTO)
                : Paths.get(ARCHIVO_ENV_POR_DEFECTO);
        Map<String, String> variablesEnv = cargarArchivoEnv(rutaEnv);

        String accessKeyId = leerVariableEntorno("SV_ACCESS_KEY_ID", variablesEnv);
        if (accessKeyId.contains("|") || accessKeyId.length() > 128) {
            throw new IllegalStateException("SV_ACCESS_KEY_ID no puede contener el caracter |");
        }

        return new Configuracion(
                leerEnteroPositivo(props, "puerto"),
                leerObligatoria(props, "servidor.ip"),
                leerEnteroPositivo(props, "servidor.puerto"),
                leerEnteroPositivo(props, "trama.maximo.bytes"),
                leerEnteroPositivo(props, "limite.peticiones.por.segundo"),
                leerEnteroPositivo(props, "tiempo.espera.cliente.ms"),
                leerEnteroPositivo(props, "tiempo.espera.servidor.ms"),
                accessKeyId,
                decodificarPsk(leerVariableEntorno("SV_PSK", variablesEnv)));
    }

    public int getPuerto() {
        return puerto;
    }

    public String getServidorIp() {
        return servidorIp;
    }

    public int getServidorPuerto() {
        return servidorPuerto;
    }

    public int getTramaMaximoBytes() {
        return tramaMaximoBytes;
    }

    public int getLimitePeticionesPorSegundo() {
        return limitePeticionesPorSegundo;
    }

    public int getTiempoEsperaClienteMs() {
        return tiempoEsperaClienteMs;
    }

    public int getTiempoEsperaServidorMs() {
        return tiempoEsperaServidorMs;
    }

    public String getAccessKeyId() {
        return accessKeyId;
    }

    public byte[] getPsk() {
        return psk.clone();
    }

    private static byte[] decodificarPsk(String pskBase64) {
        byte[] psk;
        try {
            psk = Base64.getDecoder().decode(pskBase64);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("SV_PSK debe estar codificada en Base64", ex);
        }
        if (psk.length < LONGITUD_MINIMA_PSK) {
            throw new IllegalStateException(
                    "SV_PSK debe tener al menos " + LONGITUD_MINIMA_PSK + " bytes");
        }
        return psk;
    }

    private static String leerVariableEntorno(String nombre, Map<String, String> variablesEnv) {
        String valor = System.getenv(nombre);
        if (valor == null || valor.trim().isEmpty()) {
            valor = variablesEnv.get(nombre);
        }
        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException(
                    "Falta la variable de entorno obligatoria: " + nombre);
        }
        return valor.trim();
    }

    private static Map<String, String> cargarArchivoEnv(Path rutaEnv) {
        Map<String, String> resultado = new HashMap<>();
        if (rutaEnv == null || !Files.isRegularFile(rutaEnv)) {
            return resultado;
        }
        try {
            List<String> lineas = Files.readAllLines(rutaEnv, StandardCharsets.UTF_8);
            for (String linea : lineas) {
                String limpia = linea.trim();
                if (limpia.isEmpty() || limpia.startsWith("#")) {
                    continue;
                }
                int separador = limpia.indexOf('=');
                if (separador <= 0) {
                    continue;
                }
                String clave = limpia.substring(0, separador).trim();
                String valor = limpiarComillas(limpia.substring(separador + 1).trim());
                if (!clave.isEmpty() && !valor.isEmpty()) {
                    resultado.put(clave, valor);
                }
            }
        } catch (IOException ex) {
            throw new IllegalStateException("No se pudo leer el archivo .env: " + rutaEnv, ex);
        }
        return resultado;
    }

    private static String limpiarComillas(String valor) {
        if (valor.length() >= 2) {
            char inicio = valor.charAt(0);
            char fin = valor.charAt(valor.length() - 1);
            if ((inicio == '"' && fin == '"') || (inicio == '\'' && fin == '\'')) {
                return valor.substring(1, valor.length() - 1);
            }
        }
        return valor;
    }

    private static String leerObligatoria(Properties props, String clave) {
        String valor = props.getProperty(clave);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException(
                    "Falta la propiedad obligatoria en configuracion: " + clave);
        }
        return valor.trim();
    }

    private static int leerEnteroPositivo(Properties props, String clave) {
        String texto = leerObligatoria(props, clave);
        try {
            int numero = Integer.parseInt(texto);
            if (numero <= 0) {
                throw new IllegalStateException(
                        "La propiedad debe ser un entero positivo: " + clave);
            }
            return numero;
        } catch (NumberFormatException ex) {
            throw new IllegalStateException(
                    "La propiedad no es un entero valido: " + clave, ex);
        }
    }
}
