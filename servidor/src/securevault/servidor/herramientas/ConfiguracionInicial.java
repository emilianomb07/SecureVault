package securevault.servidor.herramientas;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import java.io.Console;
import securevault.servidor.seguridad.HashContrasena;

public final class ConfiguracionInicial {

    private ConfiguracionInicial() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && "contrasena".equals(args[0])) {
            prepararContrasena(Paths.get(args[1]));
            return;
        }
        if (args.length != 1) {
            throw new IllegalArgumentException("Uso: ConfiguracionInicial <directorio-nuevo> "
                    + "o ConfiguracionInicial contrasena <archivo.properties.local>");
        }
        Path directorio = Paths.get(args[0]).toAbsolutePath().normalize();
        Files.createDirectory(directorio);
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair par = generador.generateKeyPair();
        byte[] privada = par.getPrivate().getEncoded();
        byte[] psk = new byte[32];
        byte[] secretoJwt = new byte[32];
        new SecureRandom().nextBytes(psk);
        new SecureRandom().nextBytes(secretoJwt);
        try {
            Files.write(directorio.resolve("servidor.key"), privada, StandardOpenOption.CREATE_NEW);
            Files.write(directorio.resolve("servidor-publica.key"),
                    par.getPublic().getEncoded(), StandardOpenOption.CREATE_NEW);
            String entorno = "SV_ACCESS_KEY_ID=" + UUID.randomUUID() + "\nSV_PSK="
                    + Base64.getEncoder().encodeToString(psk) + "\nSV_JWT_SECRET="
                    + Base64.getEncoder().encodeToString(secretoJwt) + "\n";
            Files.write(directorio.resolve(".env"), entorno.getBytes(StandardCharsets.UTF_8),
                    StandardOpenOption.CREATE_NEW);
            System.out.println("Configuracion de comunicacion creada. No compartas la llave privada ni la PSK.");
        } finally {
            Arrays.fill(privada, (byte) 0);
            Arrays.fill(psk, (byte) 0);
            Arrays.fill(secretoJwt, (byte) 0);
        }
    }

    private static void prepararContrasena(Path archivo) throws Exception {
        if (!archivo.getFileName().toString().endsWith(".properties.local") || Files.exists(archivo)) {
            throw new IllegalArgumentException("Indica un archivo nuevo terminado en .properties.local.");
        }
        Console consola = System.console();
        if (consola == null) {
            throw new IllegalStateException("Ejecuta esta herramienta en una terminal con captura oculta.");
        }
        char[] contrasena = consola.readPassword("Contrasena: ");
        char[] confirmacion = consola.readPassword("Confirma la contrasena: ");
        byte[] sal = HashContrasena.nuevaSal();
        byte[] hash = null;
        try {
            if (contrasena == null || contrasena.length == 0 || contrasena.length > 1024
                    || !Arrays.equals(contrasena, confirmacion)) {
                throw new IllegalArgumentException("Las contrasenas deben coincidir y no estar vacias.");
            }
            hash = HashContrasena.derivar(contrasena, sal);
            String contenido = "password_hash=" + HashContrasena.aHex(hash)
                    + "\npassword_salt=" + HashContrasena.aHex(sal) + "\n";
            Files.write(archivo, contenido.getBytes(StandardCharsets.UTF_8), StandardOpenOption.CREATE_NEW);
            System.out.println("Hash y sal preparados. La cuenta debe actualizarse con acceso administrativo.");
        } finally {
            if (contrasena != null) { Arrays.fill(contrasena, '\0'); }
            if (confirmacion != null) { Arrays.fill(confirmacion, '\0'); }
            Arrays.fill(sal, (byte) 0);
            if (hash != null) { Arrays.fill(hash, (byte) 0); }
        }
    }
}
