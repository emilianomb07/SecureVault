package securevault.servidor.configuracion;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Base64;

public final class Configuracion {

    public static final String ARCHIVO_POR_DEFECTO = "servidor.properties.local";
    public static final String ARCHIVO_ENV_POR_DEFECTO = ".env";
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
    private final boolean smtpSsl;
    private final String llavePrivadaServidorRuta;
    private final Map<String, String> llavesPublicas;
    private final Map<String, String> variablesLocales;
    private final int tiempoEsperaConexionMs;
    private final int maximoConexiones;
    private final int conexionesEnEspera;
    private final int respuestaMaximoBytes;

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
            Map<String, String> llavesPublicas,
            Map<String, String> variablesLocales,
            Properties propiedades) {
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
        String seguridadSmtp = propiedades.getProperty("smtp.seguridad", smtpPuerto == 465 ? "SSL" : "STARTTLS");
        if (!"SSL".equals(seguridadSmtp) && !"STARTTLS".equals(seguridadSmtp)) {
            throw new IllegalStateException("smtp.seguridad debe ser SSL o STARTTLS.");
        }
        smtpSsl = "SSL".equals(seguridadSmtp);
        this.llavePrivadaServidorRuta = llavePrivadaServidorRuta;
        this.llavesPublicas = Collections.unmodifiableMap(llavesPublicas);
        this.variablesLocales = Collections.unmodifiableMap(variablesLocales);
        tiempoEsperaConexionMs = leerEnteroPositivo(propiedades, "tiempo.espera.conexion.ms");
        maximoConexiones = leerEnteroPositivo(propiedades, "maximo.conexiones");
        conexionesEnEspera = leerEnteroPositivo(propiedades, "conexiones.en.espera");
        respuestaMaximoBytes = leerEnteroPositivo(propiedades, "respuesta.maximo.bytes");
        if (puerto > 65535 || tramaMaximoBytes > 23068672
                || respuestaMaximoBytes > 16777216 || maximoConexiones > 128
                || conexionesEnEspera > 1024) {
            throw new IllegalStateException("Limites de comunicacion fuera de rango.");
        }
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
        props.setProperty("tiempo.espera.conexion.ms", "10000");
        props.setProperty("maximo.conexiones", "16");
        props.setProperty("conexiones.en.espera", "16");
        props.setProperty("respuesta.maximo.bytes", "16777216");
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
        String llavePrivadaRuta = rutaArchivo.toAbsolutePath().getParent().resolve(
                leerObligatoria(props, "llave.privada.servidor.ruta")).normalize().toString();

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

        Path directorioBase = rutaArchivo.toAbsolutePath().getParent();
        Path rutaEnv = directorioBase != null
                ? directorioBase.resolve(ARCHIVO_ENV_POR_DEFECTO)
                : Paths.get(ARCHIVO_ENV_POR_DEFECTO);
        Map<String, String> variablesEnv = cargarArchivoEnv(rutaEnv);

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
                llaves,
                variablesEnv,
                props);
    }

    public String leerVariableEntorno(String nombre) {
        String valor = System.getenv(nombre);
        if (valor == null || valor.trim().isEmpty()) {
            valor = variablesLocales.get(nombre);
        }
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
        return leerVariableEntorno("SV_ACCESS_KEY_ID").trim();
    }

    public String getPsk() {
        return leerVariableEntorno("SV_PSK");
    }

    public byte[] getPskBytes() {
        try {
            byte[] psk = Base64.getDecoder().decode(getPsk().trim());
            if (psk.length < 32) {
                throw new IllegalStateException("SV_PSK debe contener al menos 32 bytes.");
            }
            return psk;
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("SV_PSK debe estar codificada en Base64.", ex);
        }
    }

    public void validarComunicacion() {
        String identificador = getAccessKeyId();
        if (identificador.contains("|") || identificador.length() > 128) {
            throw new IllegalStateException("SV_ACCESS_KEY_ID invalido.");
        }
        byte[] psk = getPskBytes();
        java.util.Arrays.fill(psk, (byte) 0);
    }

    public int getTiempoEsperaConexionMs() { return tiempoEsperaConexionMs; }
    public int getMaximoConexiones() { return maximoConexiones; }
    public int getConexionesEnEspera() { return conexionesEnEspera; }
    public int getRespuestaMaximoBytes() { return respuestaMaximoBytes; }

    public String getJwtSecret() {
        return leerVariableEntorno("SV_JWT_SECRET");
    }

    public byte[] getJwtSecretBytes() {
        try {
            byte[] secreto = Base64.getDecoder().decode(getJwtSecret().trim());
            if (secreto.length < 32) {
                java.util.Arrays.fill(secreto, (byte) 0);
                throw new IllegalStateException("SV_JWT_SECRET requiere al menos 32 bytes en Base64.");
            }
            return secreto;
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("SV_JWT_SECRET debe estar codificado en Base64.", ex);
        }
    }

    public void validarAutenticacion() {
        byte[] secreto = getJwtSecretBytes();
        java.util.Arrays.fill(secreto, (byte) 0);
        getSmtpUsuario();
        getSmtpPassword();
        if (smtpPuerto > 65535 || tokenMinutos > 60 || codigoMinutos > 15 || codigoIntentos > 10) {
            throw new IllegalStateException("Limites de autenticacion fuera de rango.");
        }
    }

    public String getAesReposo() {
        return leerVariableEntorno("SV_AES_REPOSO");
    }

    public byte[] getAesReposoBytes() {
        try {
            byte[] llave = Base64.getDecoder().decode(getAesReposo().trim());
            if (llave.length != 16) {
                java.util.Arrays.fill(llave, (byte) 0);
                throw new IllegalStateException("SV_AES_REPOSO requiere exactamente 16 bytes en Base64.");
            }
            return llave;
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("SV_AES_REPOSO debe estar codificado en Base64.", ex);
        }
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

    public boolean isSmtpSsl() { return smtpSsl; }

    public String getLlavePrivadaServidorRuta() {
        return llavePrivadaServidorRuta;
    }

    public String getLlavePublicaUsuario(String username) {
        return llavesPublicas.get(username);
    }

    public Map<String, String> getLlavesPublicas() {
        return llavesPublicas;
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
