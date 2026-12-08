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

public final class ConfiguracionInicial {

    private ConfiguracionInicial() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            throw new IllegalArgumentException("Uso: ConfiguracionInicial <directorio-nuevo>");
        }
        Path directorio = Paths.get(args[0]).toAbsolutePath().normalize();
        Files.createDirectory(directorio);
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        KeyPair par = generador.generateKeyPair();
        byte[] privada = par.getPrivate().getEncoded();
        byte[] psk = new byte[32];
        new SecureRandom().nextBytes(psk);
        try {
            Files.write(directorio.resolve("servidor.key"), privada, StandardOpenOption.CREATE_NEW);
            Files.write(directorio.resolve("servidor-publica.key"),
                    par.getPublic().getEncoded(), StandardOpenOption.CREATE_NEW);
            String entorno = "SV_ACCESS_KEY_ID=" + UUID.randomUUID() + "\nSV_PSK="
                    + Base64.getEncoder().encodeToString(psk) + "\n";
            Files.write(directorio.resolve(".env"), entorno.getBytes(StandardCharsets.UTF_8),
                    StandardOpenOption.CREATE_NEW);
            System.out.println("Configuracion de comunicacion creada. No compartas la llave privada ni la PSK.");
        } finally {
            Arrays.fill(privada, (byte) 0);
            Arrays.fill(psk, (byte) 0);
        }
    }
}
