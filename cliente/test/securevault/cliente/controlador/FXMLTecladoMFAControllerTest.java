package securevault.cliente.controlador;

import java.lang.reflect.Field;
import java.net.URL;
import java.util.Arrays;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javafx.application.Platform;
import javafx.embed.swing.JFXPanel;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.stage.Stage;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.seguridad.SecretoTemporal;

public final class FXMLTecladoMFAControllerTest {

    private FXMLTecladoMFAControllerTest() {
    }

    public static void main(String[] args) throws Exception {
        new JFXPanel();
        Platform.setImplicitExit(false);
        FutureTask<Void> pruebas = new FutureTask<>(() -> {
            cargaDeshabilitadoHastaConfigurarlo();
            capturaDigitosEnOrden();
            muestraSolamenteLaMascara();
            respetaLaLongitudMaxima();
            borrarUltimoSobrescribeLaPosicion();
            borrarEnVacioNoFalla();
            limpiarSobrescribeLaCaptura();
            extraerLimpiaYEntregaUnSecretoDeUnSoloUso();
            rechazaExtraerUnaCapturaVacia();
            reconfigurarBorraElArregloAnterior();
            rechazaLongitudesInvalidas();
            confirmaYCancelaDesdeLaPantallaInicial();
            cerrarLaVentanaLimpiaLaCaptura();
            return null;
        });
        try {
            Platform.runLater(pruebas);
            pruebas.get(30, TimeUnit.SECONDS);
            System.out.println("Pruebas del teclado MFA superadas: 13.");
        } finally {
            Platform.exit();
        }
    }

    private static void cargaDeshabilitadoHastaConfigurarlo() throws Exception {
        Escenario escenario = new Escenario();
        comprobar(escenario.vista.isDisabled(), "El teclado debe iniciar deshabilitado.");
        escenario.pulsar("btn1");
        comprobar(escenario.controlador.estaVacio(), "Se capturo antes de configurar.");
        escenario.controlador.configurarLongitudMaxima(3);
        comprobar(!escenario.vista.isDisabled(), "El teclado no se habilito.");
    }

    private static void capturaDigitosEnOrden() throws Exception {
        Escenario escenario = teclado(3);
        escenario.pulsar("btn1");
        escenario.pulsar("btn0");
        escenario.pulsar("btn9");
        comprobar(!escenario.controlador.estaVacio(), "No se registro la captura.");
        comprobarSecreto(escenario.controlador.extraerSecreto(), new char[] {'1', '0', '9'});
    }

    private static void muestraSolamenteLaMascara() throws Exception {
        Escenario escenario = teclado(3);
        escenario.pulsar("btn4");
        escenario.pulsar("btn5");
        comprobar("\u2022\u2022".equals(escenario.mascara.getText()),
                "La pantalla debe mostrar puntos, no el codigo.");
        escenario.controlador.limpiar();
    }

    private static void respetaLaLongitudMaxima() throws Exception {
        Escenario escenario = teclado(3);
        escenario.pulsar("btn1");
        escenario.pulsar("btn2");
        escenario.pulsar("btn3");
        escenario.pulsar("btn4");
        comprobar(escenario.mascara.getText().length() == 3,
                "La mascara excedio la longitud permitida.");
        comprobarSecreto(escenario.controlador.extraerSecreto(), new char[] {'1', '2', '3'});
    }

    private static void borrarUltimoSobrescribeLaPosicion() throws Exception {
        Escenario escenario = teclado(3);
        escenario.pulsar("btn1");
        escenario.pulsar("btn2");
        char[] contenido = contenidoLocal(escenario.controlador);
        escenario.pulsar("btnBorrar");
        comprobar(contenido[1] == '\0', "La posicion eliminada no quedo sobrescrita.");
        comprobar(escenario.mascara.getText().length() == 1, "La mascara no se actualizo.");
        comprobarSecreto(escenario.controlador.extraerSecreto(), new char[] {'1'});
    }

    private static void borrarEnVacioNoFalla() throws Exception {
        Escenario escenario = teclado(3);
        escenario.pulsar("btnBorrar");
        comprobar(escenario.controlador.estaVacio(), "El teclado dejo de estar vacio.");
        comprobar(escenario.mascara.getText().isEmpty(), "Se agrego contenido a la mascara.");
    }

    private static void limpiarSobrescribeLaCaptura() throws Exception {
        Escenario escenario = teclado(3);
        escenario.pulsar("btn7");
        escenario.pulsar("btn8");
        char[] contenido = contenidoLocal(escenario.controlador);
        escenario.pulsar("btnLimpiar");
        escenario.pulsar("btnLimpiar");
        comprobarBorrado(contenido);
        comprobar(escenario.controlador.estaVacio(), "No se vacio la captura.");
        comprobar(escenario.mascara.getText().isEmpty(), "No se vacio la mascara.");
    }

    private static void extraerLimpiaYEntregaUnSecretoDeUnSoloUso() throws Exception {
        Escenario escenario = teclado(3);
        escenario.pulsar("btn6");
        escenario.pulsar("btn0");
        char[] contenido = contenidoLocal(escenario.controlador);
        try (SecretoTemporal secreto = escenario.controlador.extraerSecreto()) {
            comprobarBorrado(contenido);
            comprobar(escenario.controlador.estaVacio(), "La captura no se limpio al extraer.");
            comprobar(escenario.mascara.getText().isEmpty(), "La mascara no se limpio al extraer.");
            AtomicReference<char[]> observado = new AtomicReference<>();
            secreto.usar(captura -> {
                comprobar(Arrays.equals(captura, new char[] {'6', '0'}),
                        "Se altero la captura entregada.");
                observado.set(captura);
            });
            comprobarBorrado(observado.get());
            comprobarExcepcion(IllegalStateException.class,
                    () -> secreto.usar(observado::set));
        }
    }

    private static void rechazaExtraerUnaCapturaVacia() throws Exception {
        Escenario escenario = teclado(3);
        comprobarExcepcion(IllegalStateException.class,
                () -> escenario.controlador.extraerSecreto());
    }

    private static void reconfigurarBorraElArregloAnterior() throws Exception {
        Escenario escenario = teclado(3);
        escenario.pulsar("btn1");
        escenario.pulsar("btn2");
        char[] anterior = contenidoLocal(escenario.controlador);
        escenario.controlador.configurarLongitudMaxima(1);
        comprobarBorrado(anterior);
        comprobar(escenario.mascara.getText().isEmpty(), "Se conservo la mascara anterior.");
        escenario.pulsar("btn9");
        escenario.pulsar("btn8");
        comprobarSecreto(escenario.controlador.extraerSecreto(), new char[] {'9'});
    }

    private static void rechazaLongitudesInvalidas() throws Exception {
        Escenario escenario = new Escenario();
        comprobarExcepcion(IllegalArgumentException.class,
                () -> escenario.controlador.configurarLongitudMaxima(0));
        comprobarExcepcion(IllegalArgumentException.class,
                () -> escenario.controlador.configurarLongitudMaxima(-1));
        comprobar(escenario.vista.isDisabled(), "Se habilito una configuracion invalida.");
    }

    private static void confirmaYCancelaDesdeLaPantallaInicial() throws Exception {
        FXMLLoader cargador = new FXMLLoader(recurso("FXMLInicio.fxml"));
        Parent vista = cargador.load();
        FXMLTecladoMFAController controlador =
                (FXMLTecladoMFAController) cargador.getNamespace().get("tecladoMfaController");
        Label estado = (Label) cargador.getNamespace().get("lbEstado");
        pulsar(vista, "btnConfirmar");
        comprobar(estado.getText().contains("Introduce"), "Se acepto una captura vacia.");
        pulsar(vista, "btn1");
        pulsar(vista, "btn2");
        char[] contenido = contenidoLocal(controlador);
        pulsar(vista, "btnConfirmar");
        comprobar(estado.getText().contains("descartada"), "No se proceso la captura.");
        comprobarBorrado(contenido);
        comprobar(controlador.estaVacio(), "La confirmacion no limpio el teclado.");
        pulsar(vista, "btn3");
        pulsar(vista, "btnCancelar");
        comprobarBorrado(contenido);
        comprobar(controlador.estaVacio(), "La cancelacion no limpio el teclado.");
        comprobar(estado.getText().contains("cancelada"), "No se confirmo la cancelacion.");
    }

    private static void cerrarLaVentanaLimpiaLaCaptura() throws Exception {
        Stage ventana = new Stage();
        try {
            new SecureVaultCliente().start(ventana);
            Parent vista = ventana.getScene().getRoot();
            pulsar(vista, "btn1");
            Label mascara = (Label) vista.lookup("#lbCaptura");
            comprobar(mascara.getText().length() == 1, "No se capturo en la ventana.");
            ventana.close();
            comprobar(mascara.getText().isEmpty(), "Cerrar la ventana no limpio la captura.");
        } finally {
            ventana.close();
        }
    }

    private static Escenario teclado(int longitudMaxima) throws Exception {
        Escenario escenario = new Escenario();
        escenario.controlador.configurarLongitudMaxima(longitudMaxima);
        return escenario;
    }

    private static URL recurso(String nombre) {
        URL ruta = FXMLTecladoMFAControllerTest.class.getResource(
                "/securevault/cliente/vista/" + nombre);
        comprobar(ruta != null, "No se encontro la vista requerida.");
        return ruta;
    }

    private static void pulsar(Parent vista, String id) {
        Button boton = (Button) vista.lookup("#" + id);
        comprobar(boton != null, "No se encontro un boton requerido.");
        boton.fire();
    }

    private static char[] contenidoLocal(FXMLTecladoMFAController controlador) throws Exception {
        Field campo = FXMLTecladoMFAController.class.getDeclaredField("contenido");
        campo.setAccessible(true);
        return (char[]) campo.get(controlador);
    }

    private static void comprobarSecreto(SecretoTemporal secreto, char[] esperado) {
        try (SecretoTemporal captura = secreto) {
            captura.usar(contenido -> comprobar(Arrays.equals(contenido, esperado),
                    "El secreto no contiene los digitos esperados."));
        } finally {
            Arrays.fill(esperado, '\0');
        }
    }

    private static void comprobarBorrado(char[] contenido) {
        comprobar(contenido != null, "No se recibio el arreglo por comprobar.");
        for (char caracter : contenido) {
            comprobar(caracter == '\0', "La captura no quedo sobrescrita.");
        }
    }

    private static void comprobarExcepcion(
            Class<? extends RuntimeException> tipo, Runnable accion) {
        try {
            accion.run();
        } catch (RuntimeException ex) {
            comprobar(tipo.isInstance(ex), "Se obtuvo una excepcion distinta.");
            return;
        }
        throw new AssertionError("No se obtuvo la excepcion esperada.");
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) {
            throw new AssertionError(mensaje);
        }
    }

    private static final class Escenario {

        private final Parent vista;
        private final FXMLTecladoMFAController controlador;
        private final Label mascara;

        private Escenario() throws Exception {
            FXMLLoader cargador = new FXMLLoader(recurso("FXMLTecladoMFA.fxml"));
            vista = cargador.load();
            controlador = cargador.getController();
            mascara = (Label) cargador.getNamespace().get("lbCaptura");
        }

        private void pulsar(String id) {
            FXMLTecladoMFAControllerTest.pulsar(vista, id);
        }
    }
}
