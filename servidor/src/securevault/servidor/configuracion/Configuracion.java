package securevault.servidor.configuracion;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

public final class Configuracion {

    public static final String ARCHIVO_POR_DEFECTO = "servidor.properties.local";
    private static final String PREFIJO_LLAVE_PUBLICA = "llave.publica.";

    private final String ipEscucha;
    private final int puerto;
    private final int tramaMaximoBytes;
    private final String bdUrl;
    private final String bdUsuario;
    private final int tokenMinutos;
    private final int codigoMinutos;
    private final int codigoIntentos;
    private final String smtpHost;
    private final int smtpPuerto;
    private final String llavePrivadaServidorRuta;
    private final Map<String, String> llavesPublicas;

    private Configuracion(
            String ipEscucha,
            int puerto,
            int tramaMaximoBytes,
            String bdUrl,
            String bdUsuario,
            int tokenMinutos,
            int codigoMinutos,
            int codigoIntentos,
            String smtpHost,
            int smtpPuerto,
            String llavePrivadaServidorRuta,
            Map<String, String> llavesPublicas) {
        this.ipEscucha = ipEscucha;
        this.puerto = puerto;
        this.tramaMaximoBytes = tramaMaximoBytes;
        this.bdUrl = bdUrl;
        this.bdUsuario = bdUsuario;
        this.tokenMinutos = tokenMinutos;
        this.codigoMinutos = codigoMinutos;
        this.codigoIntentos = codigoIntentos;
        this.smtpHost = smtpHost;
        this.smtpPuerto = smtpPuerto;
        this.llavePrivadaServidorRuta = llavePrivadaServidorRuta;
        this.llavesPublicas = Collections.unmodifiableMap(llavesPublicas);
    }

    public static Configuracion cargar() {
        return cargar(Paths.get(ARCHIVO_POR_DEFECTO));
    }

    public static Configuracion cargar(Path rutaArchivo) {
        if (rutaArchivo == null || !Files.isRegularFile(rutaArchivo)) {
            throw new IllegalStateException(
                    "No se encontro el archivo de configuracion: " + rutaArchivo
                    + ". Copia servidor.properties.example como " + ARCHIVO_POR_DEFECTO + ".");
        }

        Properties props = new Properties();
        try (InputStream entrada = Files.newInputStream(rutaArchivo)) {
            props.load(entrada);
        } catch (IOException ex) {
            throw new IllegalStateException(
                    "No se pudo leer el archivo de configuracion: " + rutaArchivo, ex);
        }

        String ipEscucha = leerObligatoria(props, "ip.escucha");
        int puerto = leerEnteroPositivo(props, "puerto");
        int tramaMaximoBytes = leerEnteroPositivo(props, "trama.maximo.bytes");
        String bdUrl = leerObligatoria(props, "bd.url");
        String bdUsuario = leerObligatoria(props, "bd.usuario");
        int tokenMinutos = leerEnteroPositivo(props, "token.minutos");
        int codigoMinutos = leerEnteroPositivo(props, "codigo.minutos");
        int codigoIntentos = leerEnteroPositivo(props, "codigo.intentos");
        String smtpHost = leerObligatoria(props, "smtp.host");
        int smtpPuerto = leerEnteroPositivo(props, "smtp.puerto");
        String llavePrivadaRuta = leerObligatoria(props, "llave.privada.servidor.ruta");

        Map<String, String> llaves = new HashMap<>();
        for (String nombrePropiedad : props.stringPropertyNames()) {
            if (nombrePropiedad.startsWith(PREFIJO_LLAVE_PUBLICA)) {
                String usuario = nombrePropiedad.substring(PREFIJO_LLAVE_PUBLICA.length()).trim();
                String valor = props.getProperty(nombrePropiedad, "").trim();
                if (!usuario.isEmpty() && !valor.isEmpty()) {
                    llaves.put(usuario, valor);
                }
            }
        }

        return new Configuracion(
                ipEscucha,
                puerto,
                tramaMaximoBytes,
                bdUrl,
                bdUsuario,
                tokenMinutos,
                codigoMinutos,
                codigoIntentos,
                smtpHost,
                smtpPuerto,
                llavePrivadaRuta,
                llaves);
    }

    public static String leerVariableEntorno(String nombre) {
        String valor = System.getenv(nombre);
        if (valor == null || valor.trim().isEmpty()) {
            throw new IllegalStateException(
                    "Falta la variable de entorno obligatoria: " + nombre);
        }
        return valor;
    }

    public void validarVariablesEntornoCompletas() {
        leerVariableEntorno("SV_ACCESS_KEY_ID");
        leerVariableEntorno("SV_PSK");
        leerVariableEntorno("SV_JWT_SECRET");
        leerVariableEntorno("SV_AES_REPOSO");
        leerVariableEntorno("SV_DB_PASSWORD");
        leerVariableEntorno("SV_SMTP_USER");
        leerVariableEntorno("SV_SMTP_PASSWORD");
    }

    public String getIpEscucha() {
        return ipEscucha;
    }

    public int getPuerto() {
        return puerto;
    }

    public int getTramaMaximoBytes() {
        return tramaMaximoBytes;
    }

    public String getBdUrl() {
        return bdUrl;
    }

    public String getBdUsuario() {
        return bdUsuario;
    }

    public String getBdPassword() {
        return leerVariableEntorno("SV_DB_PASSWORD");
    }

    public String getAccessKeyId() {
        return leerVariableEntorno("SV_ACCESS_KEY_ID");
    }

    public String getPsk() {
        return leerVariableEntorno("SV_PSK");
    }

    public String getJwtSecret() {
        return leerVariableEntorno("SV_JWT_SECRET");
    }

    public String getAesReposo() {
        return leerVariableEntorno("SV_AES_REPOSO");
    }

    public String getSmtpUsuario() {
        return leerVariableEntorno("SV_SMTP_USER");
    }

    public String getSmtpPassword() {
        return leerVariableEntorno("SV_SMTP_PASSWORD");
    }

    public int getTokenMinutos() {
        return tokenMinutos;
    }

    public int getCodigoMinutos() {
        return codigoMinutos;
    }

    public int getCodigoIntentos() {
        return codigoIntentos;
    }

    public String getSmtpHost() {
        return smtpHost;
    }

    public int getSmtpPuerto() {
        return smtpPuerto;
    }

    public String getLlavePrivadaServidorRuta() {
        return llavePrivadaServidorRuta;
    }

    public String getLlavePublicaUsuario(String username) {
        return llavesPublicas.get(username);
    }

    public Map<String, String> getLlavesPublicas() {
        return llavesPublicas;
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
