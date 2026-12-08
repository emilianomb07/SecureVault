package securevault.cliente.red;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import securevault.cliente.configuracion.Configuracion;
import securevault.cliente.protocolo.CifradoHibrido;
import securevault.cliente.protocolo.Mensaje;
import securevault.cliente.protocolo.Trama;
import securevault.servidor.red.ServidorTCP;

public final class ComunicacionSeguraTest {

    private static int pruebas;

    private ComunicacionSeguraTest() {
    }

    public static void main(String[] args) throws Exception {
        try (Entorno e = new Entorno(100, true)) {
            Path inicial = e.directorio.resolve("configuracion-inicial");
            securevault.servidor.herramientas.ConfiguracionInicial.main(new String[] {inicial.toString()});
            java.security.interfaces.RSAKey publicaGenerada = (java.security.interfaces.RSAKey)
                    securevault.cliente.protocolo.Llaves.cargarPublica(inicial.resolve("servidor-publica.key"));
            java.security.interfaces.RSAKey privada = (java.security.interfaces.RSAKey)
                    securevault.servidor.protocolo.Llaves.cargarPrivada(inicial.resolve("servidor.key"));
            comprobar(publicaGenerada.getModulus().equals(privada.getModulus()), "Las llaves generadas no corresponden.");
            comprobar(Files.isRegularFile(inicial.resolve(".env")), "No se genero la configuracion HMAC.");
            esperarFallo(() -> securevault.servidor.herramientas.ConfiguracionInicial.main(
                    new String[] {inicial.toString()}));
            Mensaje solicitud = Mensaje.solicitud("COMPROBAR_CONEXION", new byte[0]);
            Mensaje respuesta = e.cliente().enviar(solicitud);
            comprobar(respuesta.getEstado() == 200 && solicitud.getId().equals(respuesta.getId())
                    && "DISPONIBLE".equals(new String(respuesta.getDatos(), StandardCharsets.UTF_8)),
                    "Fallo el intercambio completo.");
            comprobar(e.cliente().enviar(Mensaje.solicitud("NO_EXISTE", new byte[0])).getEstado() == 404,
                    "Se acepto una operacion desconocida.");
            comprobar(e.cliente().enviar(Mensaje.solicitud("COMPROBAR_CONEXION", new byte[] {1}))
                    .getEstado() == 400, "Se aceptaron datos no previstos.");
            rechazaAlteraciones(e);
            rechazaTramas(e);
            probarError(413, () -> e.cliente().enviar(
                    Mensaje.solicitud("COMPROBAR_CONEXION", new byte[5000])));
            comprobar(e.cliente().enviar(solicitud).getEstado() == 200,
                    "El servidor no continuo despues de entradas invalidas.");
            Path publica = e.directorio.resolve("publica.key");
            byte[] original = Files.readAllBytes(publica);
            Files.write(publica, generarPar().getPublic().getEncoded());
            try {
                probarError(500, () -> e.cliente().enviar(solicitud));
            } finally {
                Files.write(publica, original);
            }
            probarTiempoEspera(e);
        }
        try (Entorno e = new Entorno(1, true)) {
            boolean rechazado = false;
            for (int intento = 0; intento < 4 && !rechazado; intento++) {
                try {
                    e.cliente().enviar(Mensaje.solicitud("COMPROBAR_CONEXION", new byte[0]));
                } catch (ErrorProxyException ex) {
                    comprobar(ex.getCodigo() == 429, "Codigo de proxy inesperado.");
                    rechazado = true;
                }
            }
            if (!rechazado) {
                throw new AssertionError("No se aplico el limite por IP.");
            }
        }
        try (Entorno e = new Entorno(100, false)) {
            probarError(500, () -> e.cliente().enviar(
                    Mensaje.solicitud("COMPROBAR_CONEXION", new byte[0])));
        }
        System.out.println("Pruebas de comunicacion segura superadas: " + pruebas + ".");
    }

    private static void rechazaAlteraciones(Entorno e) throws Exception {
        byte[] llave = CifradoHibrido.generarLlave();
        byte[] datos = Mensaje.solicitud("COMPROBAR_CONEXION", new byte[0]).codificar();
        try {
            byte[] paquete = CifradoHibrido.cifrarSolicitud(datos, llave, e.par.getPublic());
            securevault.servidor.protocolo.CifradoHibrido.Solicitud abierta =
                    securevault.servidor.protocolo.CifradoHibrido.abrirSolicitud(
                            paquete, e.par.getPrivate(), 65536);
            byte[] claro = abierta.getContenido();
            abierta.close();
            boolean borrado = true;
            for (byte valor : claro) {
                borrado &= valor == 0;
            }
            comprobar(borrado, "El cierre no borro el contenido descifrado.");
            try {
                abierta.responder(datos);
                throw new AssertionError("Se reutilizo una llave despues del cierre.");
            } catch (IllegalStateException ex) {
                pruebas++;
            }
            byte[] alterado = paquete.clone();
            alterado[alterado.length - 1] ^= 1;
            comprobar(e.enviarAlServidor(e.sobre(alterado)).length == 0,
                    "Se acepto un cifrado alterado con HMAC valido.");
            byte[] sobre = e.sobre(paquete);
            int inicioHmac = sobre.length - 44;
            sobre[inicioHmac] = (byte) (sobre[inicioHmac] == 'A' ? 'B' : 'A');
            comprobar(e.enviarAlServidor(sobre).length == 0, "Se acepto HMAC alterado.");
            byte[] pskErronea = e.psk.clone();
            pskErronea[0] ^= 1;
            comprobar(e.enviarAlServidor(securevault.proxy.protocolo.SobreHmac.armar(
                    e.identificador, paquete, pskErronea)).length == 0, "Se acepto PSK incorrecta.");
            Arrays.fill(pskErronea, (byte) 0);
            byte[] respuesta = CifradoHibrido.cifrarRespuesta(datos, llave);
            byte[] segunda = CifradoHibrido.cifrarRespuesta(datos, llave);
            comprobar(!Arrays.equals(respuesta, segunda), "Se reutilizo el IV de respuesta.");
            comprobar(Arrays.equals(datos, CifradoHibrido.abrirRespuesta(respuesta, llave, 65536)),
                    "La respuesta no se pudo recuperar.");
            respuesta[respuesta.length - 1] ^= 1;
            esperarFallo(() -> CifradoHibrido.abrirRespuesta(respuesta, llave, 65536));
            esperarFallo(() -> CifradoHibrido.abrirRespuesta(paquete, llave, 65536));
            byte[] version = datos.clone();
            version[0] = '2';
            esperarFallo(() -> Mensaje.decodificar(version, 65536));
            byte[] separadorExtra = (new String(datos, StandardCharsets.UTF_8) + "|extra")
                    .getBytes(StandardCharsets.UTF_8);
            esperarFallo(() -> Mensaje.decodificar(separadorExtra, 65536));
            esperarFallo(() -> Trama.leer(new DataInputStream(new ByteArrayInputStream(
                    new byte[] {-1, -1, -1, -1})), 1024));
        } finally {
            Arrays.fill(llave, (byte) 0);
            Arrays.fill(datos, (byte) 0);
        }
    }

    private static void rechazaTramas(Entorno e) throws Exception {
        try (Socket socket = new Socket("127.0.0.1", e.puertoServidor)) {
            socket.setSoTimeout(2000);
            new DataOutputStream(socket.getOutputStream()).writeInt(Integer.MAX_VALUE);
            comprobar(socket.getInputStream().read() == -1, "Se acepto una trama gigante.");
        }
        try (Socket socket = new Socket("127.0.0.1", e.puertoServidor)) {
            socket.setSoTimeout(2000);
            DataOutputStream salida = new DataOutputStream(socket.getOutputStream());
            salida.writeInt(20);
            salida.write(1);
            socket.shutdownOutput();
            comprobar(socket.getInputStream().read() == -1, "Se acepto una trama truncada.");
        }
    }

    private static void probarTiempoEspera(Entorno e) throws Exception {
        try (Socket bloqueada = new Socket("127.0.0.1", e.puertoServidor)) {
            bloqueada.setSoTimeout(2000);
            Path ruta = e.directorio.resolve("cliente.properties.local");
            String propiedades = new String(Files.readAllBytes(ruta), StandardCharsets.UTF_8);
            Files.write(ruta, propiedades.replace("tiempo.respuesta.ms=3000",
                    "tiempo.respuesta.ms=20").getBytes(StandardCharsets.UTF_8));
            try {
                e.cliente().enviar(Mensaje.solicitud("COMPROBAR_CONEXION", new byte[0]));
                throw new AssertionError("No se respeto el tiempo de espera del cliente.");
            } catch (SocketTimeoutException ex) {
                pruebas++;
            } finally {
                Files.write(ruta, propiedades.getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    private static void probarError(int codigo, Accion accion) throws Exception {
        try {
            accion.ejecutar();
        } catch (ErrorProxyException ex) {
            comprobar(ex.getCodigo() == codigo, "Codigo de proxy inesperado.");
            return;
        }
        throw new AssertionError("No se recibio el error del proxy esperado.");
    }

    private static void esperarFallo(Accion accion) throws Exception {
        try {
            accion.ejecutar();
        } catch (IOException | GeneralSecurityException | SecurityException ex) {
            pruebas++;
            return;
        }
        throw new AssertionError("Se acepto contenido invalido.");
    }

    private static KeyPair generarPar() throws Exception {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(2048);
        return generador.generateKeyPair();
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) {
            throw new AssertionError(mensaje);
        }
        pruebas++;
    }

    private interface Accion {
        void ejecutar() throws Exception;
    }

    private static final class Entorno implements AutoCloseable {

        private final Path directorio = Files.createTempDirectory("securevault-comunicacion-");
        private final KeyPair par = generarPar();
        private final byte[] psk;
        private final String identificador;
        private final int puertoServidor;
        private final ServerSocket escuchaProxy = new ServerSocket(0);
        private final ServidorTCP servidor;
        private final Thread hiloServidor;
        private final Thread hiloProxy;
        private final AtomicReference<Throwable> fallo = new AtomicReference<>();

        private Entorno(int limite, boolean iniciarServidor) throws Exception {
            Files.write(directorio.resolve("publica.key"), par.getPublic().getEncoded());
            Files.write(directorio.resolve("privada.key"), par.getPrivate().getEncoded());
            byte[] azar = new byte[32];
            new java.security.SecureRandom().nextBytes(azar);
            Files.write(directorio.resolve(".env"), ("SV_ACCESS_KEY_ID=prueba\nSV_PSK="
                    + Base64.getEncoder().encodeToString(azar) + "\n").getBytes(StandardCharsets.UTF_8));
            Arrays.fill(azar, (byte) 0);
            try (ServerSocket reserva = new ServerSocket(0)) {
                puertoServidor = reserva.getLocalPort();
            }
            String servidorProps = "ip.escucha=127.0.0.1\npuerto=" + puertoServidor
                    + "\ntrama.maximo.bytes=65536\nbd.url=jdbc:mysql://localhost/securevault_db"
                    + "\nbd.usuario=sv_core_app\ntoken.minutos=4\ncodigo.minutos=5\ncodigo.intentos=3"
                    + "\nsmtp.host=localhost\nsmtp.puerto=465\nllave.privada.servidor.ruta=privada.key"
                    + "\ntiempo.espera.conexion.ms=500\nmaximo.conexiones=1\nconexiones.en.espera=2\n";
            Path rutaServidor = directorio.resolve("servidor.properties.local");
            Files.write(rutaServidor, servidorProps.getBytes(StandardCharsets.UTF_8));
            securevault.servidor.configuracion.Configuracion configServidor =
                    securevault.servidor.configuracion.Configuracion.cargar(rutaServidor);
            psk = configServidor.getPskBytes();
            identificador = configServidor.getAccessKeyId();
            servidor = iniciarServidor ? new ServidorTCP(configServidor) : null;
            hiloServidor = new Thread(() -> {
                if (servidor != null) {
                    try {
                        servidor.escuchar();
                    } catch (IOException ex) {
                        fallo.set(ex);
                    }
                }
            });
            hiloServidor.start();
            String proxyProps = "puerto=" + escuchaProxy.getLocalPort()
                    + "\nservidor.ip=127.0.0.1\nservidor.puerto=" + puertoServidor
                    + "\ntrama.maximo.bytes=4096\nlimite.peticiones.por.segundo=" + limite
                    + "\ntiempo.espera.cliente.ms=1000\ntiempo.espera.servidor.ms=2000\n";
            Path rutaProxy = directorio.resolve("proxy.properties.local");
            Files.write(rutaProxy, proxyProps.getBytes(StandardCharsets.UTF_8));
            securevault.proxy.configuracion.Configuracion configProxy =
                    securevault.proxy.configuracion.Configuracion.cargar(rutaProxy);
            securevault.proxy.seguridad.LimitadorPeticiones limitador =
                    new securevault.proxy.seguridad.LimitadorPeticiones(limite);
            hiloProxy = new Thread(() -> {
                while (!escuchaProxy.isClosed()) {
                    try {
                        Socket cliente = escuchaProxy.accept();
                        new securevault.proxy.red.ManejadorConexion(cliente, configProxy, limitador).run();
                    } catch (IOException ex) {
                        if (!escuchaProxy.isClosed()) {
                            fallo.set(ex);
                        }
                    }
                }
            });
            hiloProxy.start();
            String clienteProps = "proxy.host=127.0.0.1\nproxy.puerto=" + escuchaProxy.getLocalPort()
                    + "\ntiempo.conexion.ms=1000\ntiempo.respuesta.ms=3000"
                    + "\ntrama.maximo.bytes=65536\nllave.publica.servidor.ruta=publica.key\n";
            Files.write(directorio.resolve("cliente.properties.local"),
                    clienteProps.getBytes(StandardCharsets.UTF_8));
        }

        private ConexionProxy cliente() throws Exception {
            return new ConexionProxy(Configuracion.cargar(directorio.resolve("cliente.properties.local")));
        }

        private byte[] sobre(byte[] paquete) {
            return securevault.proxy.protocolo.SobreHmac.armar(identificador, paquete, psk);
        }

        private byte[] enviarAlServidor(byte[] sobre) throws Exception {
            try (Socket socket = new Socket("127.0.0.1", puertoServidor)) {
                socket.setSoTimeout(2000);
                Trama.escribir(new DataOutputStream(socket.getOutputStream()), sobre);
                int primero = socket.getInputStream().read();
                if (primero != -1) {
                    throw new AssertionError("El servidor respondio a un paquete invalido.");
                }
                return new byte[0];
            }
        }

        @Override
        public void close() throws Exception {
            escuchaProxy.close();
            if (servidor != null) {
                servidor.close();
            }
            hiloServidor.join(3000);
            hiloProxy.join(3000);
            Arrays.fill(psk, (byte) 0);
            try (Stream<Path> archivos = Files.walk(directorio)) {
                for (Path archivo : (Iterable<Path>) archivos.sorted(Comparator.reverseOrder())::iterator) {
                    Files.delete(archivo);
                }
            }
            if (hiloServidor.isAlive() || hiloProxy.isAlive() || fallo.get() != null) {
                throw new AssertionError("El entorno de prueba no termino correctamente.", fallo.get());
            }
        }
    }
}
