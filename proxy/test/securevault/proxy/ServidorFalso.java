package securevault.proxy;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import securevault.proxy.configuracion.Configuracion;
import securevault.proxy.protocolo.SobreHmac;
import securevault.proxy.protocolo.Trama;

public class ServidorFalso {

    private static final int MAXIMO_SOBRE_BYTES = 23068672;

    public static void main(String[] args) throws IOException {
        Configuracion configuracion = Configuracion.cargar();
        byte[] psk = configuracion.getPsk();
        if (args.length > 0 && "psk-incorrecta".equals(args[0])) {
            psk = new byte[32];
            new SecureRandom().nextBytes(psk);
            System.out.println("[SERVIDOR FALSO] Usando una PSK distinta a la del proxy");
        }
        String accessKeyId = configuracion.getAccessKeyId();
        byte[] pskUsada = psk;

        try (ServerSocket servidor = new ServerSocket(
                configuracion.getServidorPuerto(), 50, InetAddress.getByName(configuracion.getServidorIp()))) {
            System.out.println("[SERVIDOR FALSO] Escuchando en " + configuracion.getServidorIp()
                    + ":" + configuracion.getServidorPuerto());
            while (true) {
                Socket conexion = servidor.accept();
                new Thread(() -> atender(conexion, accessKeyId, pskUsada)).start();
            }
        }
    }

    private static void atender(Socket conexion, String accessKeyId, byte[] psk) {
        try (Socket socket = conexion) {
            DataInputStream entrada = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            DataOutputStream salida = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            byte[] sobre = Trama.leer(entrada, MAXIMO_SOBRE_BYTES);
            byte[] paquete;
            try {
                paquete = SobreHmac.abrir(sobre, accessKeyId, psk);
            } catch (SecurityException ex) {
                System.out.println("[SERVIDOR FALSO] Sobre rechazado: " + ex.getMessage());
                return;
            }
            System.out.println("[SERVIDOR FALSO] Sobre valido, paquete de " + paquete.length + " bytes");
            Trama.escribir(salida, ("CIFRADA|eco|" + paquete.length).getBytes(StandardCharsets.UTF_8));
        } catch (IOException ex) {
            System.out.println("[SERVIDOR FALSO] Error: " + ex.getMessage());
        }
    }
}
