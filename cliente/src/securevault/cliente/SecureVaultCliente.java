package securevault.cliente;

import java.io.IOException;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;
import javafx.animation.PauseTransition;
import javafx.concurrent.Task;
import javafx.scene.control.Alert;
import javafx.util.Duration;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import securevault.cliente.controlador.FXMLInicioSesionController;
import securevault.cliente.controlador.FXMLVerificacionMFAController;
import securevault.cliente.controlador.FXMLMenuPrincipalController;
import securevault.cliente.modelo.pojo.Sesion;
import securevault.cliente.modelo.servicio.ServicioSesion;
import securevault.cliente.modelo.servicio.ErrorSesionException;
import securevault.cliente.red.ErrorProxyException;
import securevault.cliente.seguridad.LlavesLocales;
import securevault.cliente.seguridad.SecretoTemporal;

public class SecureVaultCliente extends Application {

    private final ServicioSesion servicio;
    private final ExecutorService tareas = Executors.newSingleThreadExecutor();
    private final PauseTransition expiracion = new PauseTransition();
    private Stage ventana;
    private FXMLInicioSesionController login;
    private FXMLVerificacionMFAController mfa;
    private FXMLMenuPrincipalController menu;
    private Sesion sesion;
    private LlavesLocales llaves;
    private String desafio;
    private volatile long versionVista;
    private volatile boolean cerrada;

    public SecureVaultCliente() { this(new ServicioSesion()); }

    public SecureVaultCliente(ServicioSesion servicio) { this.servicio = servicio; }

    @Override
    public void start(Stage stage) throws IOException {
        ventana = stage;
        mostrarInicio("");
        stage.setOnHidden(evento -> detener());
        stage.show();
    }

    private void mostrarInicio(String mensaje) throws IOException {
        versionVista++;
        desafio = null;
        expiracion.stop();
        FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLInicioSesion.fxml"));
        Parent vista = cargador.load();
        login = cargador.getController();
        login.configurar(this);
        login.mostrarEstado(mensaje);
        mfa = null;
        menu = null;
        mostrar(vista, "Iniciar sesión", 480, 500);
    }

    private void mostrar(Parent vista, String titulo, int alto, int minimo) {
        ventana.setTitle("SecureVault - " + titulo);
        ventana.setMinWidth(400);
        ventana.setMinHeight(minimo);
        ventana.setScene(new Scene(vista, 480, alto));
        ventana.sizeToScene();
    }

    public void iniciar(String usuario, SecretoTemporal contrasena) {
        FXMLInicioSesionController actual = login;
        long version = versionVista;
        ejecutar(() -> {
            try (SecretoTemporal secreto = contrasena) {
                if (cerrada || version != versionVista) { return null; }
                return servicio.iniciar(usuario, secreto);
            }
        }, referencia -> {
            try {
                FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLVerificacionMFA.fxml"));
                Parent vista = cargador.load();
                actual.limpiarContrasena();
                versionVista++;
                desafio = referencia;
                mfa = cargador.getController();
                mfa.configurar(this);
                mfa.mostrarEstado("Se envió un código al correo registrado.");
                login = null;
                mostrar(vista, "Verificar código", 600, 640);
            } catch (IOException ex) { actual.mostrarEstado("No se pudo abrir la verificación. Intenta nuevamente."); }
        }, ex -> actual.mostrarEstado(mensaje(ex)), referencia -> { });
    }

    public void verificar(SecretoTemporal codigo) {
        FXMLVerificacionMFAController actual = mfa;
        String referencia = desafio;
        long version = versionVista;
        ejecutar(() -> {
            try (SecretoTemporal secreto = codigo) {
                if (cerrada || version != versionVista) { return null; }
                return servicio.verificar(referencia, secreto);
            }
        }, acceso -> {
            if (!acceso.estaVigente()) {
                descartarSesion(acceso);
                volverAlInicio("La sesión expiró. Inicia sesión nuevamente.");
                return;
            }
            try {
                FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLMenuPrincipal.fxml"));
                Parent vista = cargador.load();
                versionVista++;
                sesion = acceso;
                desafio = null;
                actual.limpiarCodigo();
                menu = cargador.getController();
                menu.configurar(this, sesion);
                mfa = null;
                mostrar(vista, "Menú principal", 360, 400);
                expiracion.setDuration(Duration.millis(Math.max(1, sesion.getExpiracion() - System.currentTimeMillis())));
                expiracion.setOnFinished(evento -> {
                    limpiarSesion();
                    volverAlInicio("La sesión expiró. Inicia sesión nuevamente.");
                });
                expiracion.playFromStart();
            } catch (IOException ex) {
                descartarSesion(acceso);
                actual.mostrarEstado("No se pudo abrir el menú. Inicia sesión nuevamente.");
            }
        }, ex -> {
            if (ex instanceof ErrorSesionException) {
                int estado = ((ErrorSesionException) ex).getEstado();
                if (estado == 401 || estado == 409 || estado == 410 || estado == 423) {
                    volverAlInicio(mensaje(ex));
                    return;
                }
            }
            actual.mostrarEstado(mensaje(ex));
        }, this::descartarSesion);
    }

    public void cancelarMfa() {
        if (mfa != null) { mfa.limpiarCodigo(); }
        volverAlInicio("");
    }

    public void cargarLlaves() {
        if (sesion == null || !sesion.estaVigente() || "AUDITOR".equals(sesion.getRol())) { return; }
        FXMLMenuPrincipalController actual = menu;
        ejecutar(servicio::cargarLlaves, cargadas -> {
            if (llaves != null) { llaves.close(); }
            llaves = cargadas;
            actual.mostrarEstado("Llaves cargadas.");
        }, ex -> actual.mostrarEstado("No se pudieron cargar las llaves. Revisa su configuración y formato."),
                LlavesLocales::close);
    }

    public void cerrarSesion() {
        if (sesion == null) { return; }
        String token = sesion.getToken();
        limpiarSesion();
        volverAlInicio("Cerrando sesión...");
        FXMLInicioSesionController actual = login;
        ejecutar(() -> { servicio.cerrar(token); return Boolean.TRUE; }, resultado -> actual.mostrarEstado("Sesión cerrada."),
                ex -> actual.mostrarEstado("Se cerró la sesión local. No se pudo confirmar el cierre con el servidor."),
                resultado -> { });
    }

    private void limpiarSesion() {
        expiracion.stop();
        if (llaves != null) { llaves.close(); llaves = null; }
        if (sesion != null) { sesion.close(); sesion = null; }
    }

    private void volverAlInicio(String mensaje) {
        try { mostrarInicio(mensaje); }
        catch (IOException ex) { new Alert(Alert.AlertType.ERROR, "No se pudo abrir el inicio de sesión.").show(); }
    }

    private <T> void ejecutar(Callable<T> operacion, Consumer<T> exito,
            Consumer<Exception> fallo, Consumer<T> descartar) {
        long version = versionVista;
        Task<T> tarea = new Task<T>() {
            @Override
            protected T call() throws Exception {
                T resultado = operacion.call();
                if (resultado != null && (cerrada || version != versionVista)) {
                    descartar.accept(resultado);
                    return null;
                }
                return resultado;
            }
        };
        tarea.setOnSucceeded(evento -> {
            T resultado = tarea.getValue();
            if (resultado == null) { return; }
            if (cerrada || version != versionVista) { descartar.accept(resultado); }
            else { exito.accept(resultado); }
        });
        tarea.setOnFailed(evento -> {
            if (!cerrada && version == versionVista) {
                Throwable error = tarea.getException();
                fallo.accept(error instanceof Exception ? (Exception) error : new IOException("Fallo de servicio."));
            }
        });
        tareas.execute(tarea);
    }

    private void descartarSesion(Sesion acceso) {
        String token = acceso.getToken();
        acceso.close();
        revocarEnSegundoPlano(token);
    }

    private void revocarEnSegundoPlano(String token) {
        if (token == null) { return; }
        Runnable revocar = () -> {
            try { servicio.cerrar(token); }
            catch (Exception ex) { System.err.println("No se pudo confirmar la revocación de la sesión."); }
        };
        if (cerrada && !javafx.application.Platform.isFxApplicationThread()) { revocar.run(); return; }
        try { tareas.execute(revocar); }
        catch (RejectedExecutionException ex) { System.err.println("La sesión quedará sujeta a su expiración."); }
    }

    private static String mensaje(Exception error) {
        if (error instanceof ErrorSesionException) { return error.getMessage(); }
        if (error instanceof ErrorProxyException) {
            int codigo = ((ErrorProxyException) error).getCodigo();
            if (codigo == 429) { return "Demasiadas solicitudes. Espera un momento e intenta nuevamente."; }
            if (codigo == 413) { return "La solicitud supera el tamaño permitido."; }
        }
        return "No se pudo completar la operación. Revisa la conexión y la configuración local.";
    }

    private void detener() {
        if (cerrada) { return; }
        cerrada = true;
        versionVista++;
        desafio = null;
        if (login != null) { login.limpiarContrasena(); }
        if (mfa != null) { mfa.limpiarCodigo(); }
        String token = sesion == null ? null : sesion.getToken();
        limpiarSesion();
        revocarEnSegundoPlano(token);
        tareas.shutdown();
    }

    @Override
    public void stop() { detener(); }

    public static void main(String[] args) {
        launch(args);
    }
}
