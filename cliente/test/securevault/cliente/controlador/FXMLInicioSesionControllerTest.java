package securevault.cliente.controlador;

import java.lang.reflect.Field;
import java.net.URL;
import java.util.Arrays;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.embed.swing.JFXPanel;
import javafx.event.Event;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;
import securevault.cliente.SecureVaultCliente;

public final class FXMLInicioSesionControllerTest {

    private FXMLInicioSesionControllerTest() {
    }

    public static void main(String[] args) throws Exception {
        new JFXPanel();
        Platform.setImplicitExit(false);
        FutureTask<Void> pruebas = new FutureTask<>(() -> {
            cargaLaPantallaDeAcceso();
            senalaAmbosCamposVacios();
            solicitaUsuarioSinBorrarLaContrasena();
            solicitaContrasenaYConservaElUsuario();
            rechazaUnUsuarioConSoloEspacios();
            capturaCaracteresYMuestraSoloLaMascara();
            retrocesoSobrescribeElCaracterCompleto();
            ignoraAtajosYCaracteresDeControl();
            informaServicioNoDisponibleYBorraLaContrasena();
            enterEjecutaLaMismaAccion();
            corregirLaCapturaLimpiaLosMensajes();
            ampliarLaCapturaBorraElArregloAnterior();
            noRecortaLosEspaciosDeLaContrasena();
            permiteLimpiarVariasVeces();
            cerrarLaVentanaLimpiaLaCaptura();
            return null;
        });
        try {
            Platform.runLater(pruebas);
            pruebas.get(30, TimeUnit.SECONDS);
            System.out.println("Pruebas de inicio de sesion superadas: 15.");
        } finally {
            Platform.exit();
        }
    }

    private static void cargaLaPantallaDeAcceso() throws Exception {
        Escenario escenario = new Escenario();
        comprobar(escenario.usuario != null && escenario.area != null,
                "Faltan los campos de acceso.");
        comprobar(escenario.boton != null && !escenario.boton.isDisabled(),
                "El boton Continuar no esta disponible.");
        comprobar(escenario.mascara.getText().isEmpty(), "La captura debe iniciar vacia.");
        comprobar(escenario.vista.lookup("#btn1") == null,
                "El login no debe mostrar la demostracion MFA.");
    }

    private static void senalaAmbosCamposVacios() throws Exception {
        Escenario escenario = new Escenario();
        escenario.boton.fire();
        comprobar(!escenario.errorUsuario.getText().isEmpty(), "No se senalo el usuario vacio.");
        comprobar(!escenario.errorContrasena.getText().isEmpty(),
                "No se senalo la contrasena vacia.");
        comprobar(escenario.estado.getText().isEmpty(),
                "Se proceso una captura incompleta.");
    }

    private static void solicitaUsuarioSinBorrarLaContrasena() throws Exception {
        Escenario escenario = new Escenario();
        escenario.escribir("aB7!");
        escenario.boton.fire();
        comprobar(!escenario.errorUsuario.getText().isEmpty(), "No se solicito el usuario.");
        comprobar(escenario.errorContrasena.getText().isEmpty(),
                "Se reporto como vacia una contrasena capturada.");
        comprobar(escenario.mascara.getText().length() == 4,
                "Se descarto la captura antes de completar el usuario.");
        escenario.controlador.limpiarContrasena();
    }

    private static void solicitaContrasenaYConservaElUsuario() throws Exception {
        Escenario escenario = new Escenario();
        escenario.usuario.setText("operador");
        escenario.boton.fire();
        comprobar(escenario.errorUsuario.getText().isEmpty(), "Se rechazo un usuario capturado.");
        comprobar(!escenario.errorContrasena.getText().isEmpty(),
                "No se solicito la contrasena.");
        comprobar("operador".equals(escenario.usuario.getText()), "Se borro el usuario.");
    }

    private static void rechazaUnUsuarioConSoloEspacios() throws Exception {
        Escenario escenario = new Escenario();
        escenario.usuario.setText("   ");
        escenario.escribir("abc");
        escenario.boton.fire();
        comprobar(!escenario.errorUsuario.getText().isEmpty(),
                "Se acepto un usuario sin contenido.");
        comprobar(escenario.estado.getText().isEmpty(), "Se proceso una captura incompleta.");
        escenario.controlador.limpiarContrasena();
    }

    private static void capturaCaracteresYMuestraSoloLaMascara() throws Exception {
        Escenario escenario = new Escenario();
        escenario.escribir("aB7! á");
        comprobar(Arrays.equals(Arrays.copyOf(contenidoLocal(escenario.controlador), 6),
                new char[] {'a', 'B', '7', '!', ' ', 'á'}), "Se alteraron los caracteres.");
        comprobar("\u2022\u2022\u2022\u2022\u2022\u2022".equals(escenario.mascara.getText()),
                "La pantalla no muestra solamente puntos.");
        escenario.controlador.limpiarContrasena();
    }

    private static void retrocesoSobrescribeElCaracterCompleto() throws Exception {
        Escenario escenario = new Escenario();
        escenario.escribir("a\uD83D\uDE00");
        char[] contenido = contenidoLocal(escenario.controlador);
        Event.fireEvent(escenario.area, tecla(KeyCode.BACK_SPACE));
        comprobar(contenido[1] == '\0' && contenido[2] == '\0',
                "Retroceso no sobrescribio el caracter completo.");
        comprobar(escenario.mascara.getText().length() == 1,
                "La mascara no se actualizo al borrar.");
        Event.fireEvent(escenario.area, tecla(KeyCode.BACK_SPACE));
        Event.fireEvent(escenario.area, tecla(KeyCode.BACK_SPACE));
        comprobarBorrado(contenido);
        comprobar(escenario.mascara.getText().isEmpty(), "La mascara no quedo vacia.");
    }

    private static void ignoraAtajosYCaracteresDeControl() throws Exception {
        Escenario escenario = new Escenario();
        escenario.escribir("a");
        escenario.escribir("v", true, false, false);
        escenario.escribir("x", false, false, true);
        escenario.escribir("\t\r\n\0\u007f");
        Event.fireEvent(escenario.area, tecla(KeyCode.LEFT));
        Event.fireEvent(escenario.area, tecla(KeyCode.DELETE));
        escenario.escribir("@", true, true, false);
        comprobar(escenario.mascara.getText().length() == 2,
                "Se capturo un atajo o se rechazo el simbolo AltGr.");
        char[] contenido = contenidoLocal(escenario.controlador);
        comprobar(contenido[0] == 'a' && contenido[1] == '@',
                "La captura contiene caracteres no esperados.");
        escenario.controlador.limpiarContrasena();
    }

    private static void informaServicioNoDisponibleYBorraLaContrasena() throws Exception {
        Escenario escenario = new Escenario();
        escenario.usuario.setText("operador");
        escenario.escribir("abc");
        char[] contenido = contenidoLocal(escenario.controlador);
        escenario.boton.fire();
        comprobar(escenario.estado.getText().contains("no está disponible"),
                "No se informo la falta del servicio.");
        comprobarBorrado(contenido);
        comprobar(escenario.mascara.getText().isEmpty(), "Se conservo la mascara.");
        comprobar("operador".equals(escenario.usuario.getText()), "No se conservo el usuario.");
        escenario.boton.fire();
        comprobar(!escenario.errorContrasena.getText().isEmpty(),
                "Se reutilizo la contrasena del intento anterior.");
    }

    private static void enterEjecutaLaMismaAccion() throws Exception {
        for (boolean desdeUsuario : new boolean[] {true, false}) {
            Escenario escenario = new Escenario();
            escenario.usuario.setText("operador");
            escenario.escribir("abc");
            char[] contenido = contenidoLocal(escenario.controlador);
            Event.fireEvent(desdeUsuario ? escenario.usuario : escenario.area,
                    tecla(KeyCode.ENTER));
            comprobar(escenario.estado.getText().contains("no está disponible"),
                    "Enter no ejecuto la accion de Continuar.");
            comprobarBorrado(contenido);
            comprobar(escenario.errorContrasena.getText().isEmpty(),
                    "Enter ejecuto dos veces la misma accion.");
        }
    }

    private static void corregirLaCapturaLimpiaLosMensajes() throws Exception {
        Escenario escenario = new Escenario();
        escenario.boton.fire();
        escenario.usuario.setText("operador");
        comprobar(escenario.errorUsuario.getText().isEmpty(),
                "No se limpio el aviso del usuario.");
        escenario.escribir("abc");
        comprobar(escenario.errorContrasena.getText().isEmpty(),
                "No se limpio el aviso de contrasena.");
        escenario.boton.fire();
        escenario.escribir("x");
        comprobar(escenario.estado.getText().isEmpty(), "Se conservo un resultado anterior.");
        escenario.controlador.limpiarContrasena();
    }

    private static void ampliarLaCapturaBorraElArregloAnterior() throws Exception {
        Escenario escenario = new Escenario();
        char[] anterior = contenidoLocal(escenario.controlador);
        char[] entrada = new char[anterior.length + 5];
        Arrays.fill(entrada, 'x');
        escenario.escribir(new String(entrada));
        comprobarBorrado(anterior);
        char[] actual = contenidoLocal(escenario.controlador);
        comprobar(actual != anterior, "No se amplio el arreglo de captura.");
        comprobar(escenario.mascara.getText().length() == entrada.length,
                "La ampliacion perdio caracteres.");
        escenario.controlador.limpiarContrasena();
        Arrays.fill(entrada, '\0');
        comprobarBorrado(actual);
    }

    private static void noRecortaLosEspaciosDeLaContrasena() throws Exception {
        Escenario escenario = new Escenario();
        escenario.usuario.setText("operador");
        escenario.escribir(" ");
        escenario.boton.fire();
        comprobar(escenario.errorContrasena.getText().isEmpty(),
                "Se alteraron los espacios de la contrasena.");
        comprobar(escenario.estado.getText().contains("no está disponible"),
                "El cliente aplico una politica de contrasenas no acordada.");
    }

    private static void permiteLimpiarVariasVeces() throws Exception {
        Escenario escenario = new Escenario();
        escenario.escribir("abc");
        char[] contenido = contenidoLocal(escenario.controlador);
        escenario.controlador.limpiarContrasena();
        escenario.controlador.limpiarContrasena();
        comprobarBorrado(contenido);
        comprobar(escenario.mascara.getText().isEmpty(), "La mascara no se limpio.");
    }

    private static void cerrarLaVentanaLimpiaLaCaptura() throws Exception {
        Stage ventana = new Stage();
        try {
            new SecureVaultCliente().start(ventana);
            Parent vista = ventana.getScene().getRoot();
            StackPane area = (StackPane) vista.lookup("#pnContrasena");
            comprobar(area != null, "La aplicacion no abrio el login.");
            Event.fireEvent(area, new KeyEvent(KeyEvent.KEY_TYPED, "abc", "",
                    KeyCode.UNDEFINED, false, false, false, false));
            Label mascara = (Label) vista.lookup("#lbMascaraContrasena");
            comprobar(mascara.getText().length() == 3, "No se capturo en el login.");
            ventana.close();
            comprobar(mascara.getText().isEmpty(), "Cerrar la ventana no limpio la captura.");
        } finally {
            ventana.close();
        }
    }

    private static KeyEvent tecla(KeyCode codigo) {
        return new KeyEvent(KeyEvent.KEY_PRESSED, "", "", codigo,
                false, false, false, false);
    }

    private static char[] contenidoLocal(FXMLInicioSesionController controlador) throws Exception {
        Field campo = FXMLInicioSesionController.class.getDeclaredField("contrasena");
        campo.setAccessible(true);
        return (char[]) campo.get(controlador);
    }

    private static void comprobarBorrado(char[] contenido) {
        for (char caracter : contenido) {
            comprobar(caracter == '\0', "La contrasena no quedo sobrescrita.");
        }
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) {
            throw new AssertionError(mensaje);
        }
    }

    private static final class Escenario {

        private final Parent vista;
        private final FXMLInicioSesionController controlador;
        private final TextField usuario;
        private final StackPane area;
        private final Label mascara;
        private final Label errorUsuario;
        private final Label errorContrasena;
        private final Label estado;
        private final Button boton;

        private Escenario() throws Exception {
            URL recurso = FXMLInicioSesionControllerTest.class.getResource(
                    "/securevault/cliente/vista/FXMLInicioSesion.fxml");
            comprobar(recurso != null, "No se encontro la vista de acceso.");
            FXMLLoader cargador = new FXMLLoader(recurso);
            vista = cargador.load();
            controlador = cargador.getController();
            usuario = (TextField) cargador.getNamespace().get("tfUsuario");
            area = (StackPane) cargador.getNamespace().get("pnContrasena");
            mascara = (Label) cargador.getNamespace().get("lbMascaraContrasena");
            errorUsuario = (Label) cargador.getNamespace().get("lbErrorUsuario");
            errorContrasena = (Label) cargador.getNamespace().get("lbErrorContrasena");
            estado = (Label) cargador.getNamespace().get("lbEstado");
            boton = (Button) cargador.getNamespace().get("btnContinuar");
        }

        private void escribir(String texto) {
            escribir(texto, false, false, false);
        }

        private void escribir(String texto, boolean control, boolean alt, boolean meta) {
            Event.fireEvent(area, new KeyEvent(KeyEvent.KEY_TYPED, texto, "",
                    KeyCode.UNDEFINED, false, control, alt, meta));
        }
    }
}
