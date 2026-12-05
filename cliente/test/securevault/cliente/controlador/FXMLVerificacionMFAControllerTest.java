package securevault.cliente.controlador;

import java.lang.reflect.Field;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import javafx.application.Platform;
import javafx.embed.swing.JFXPanel;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.stage.Stage;

public final class FXMLVerificacionMFAControllerTest {

    private FXMLVerificacionMFAControllerTest() {
    }

    public static void main(String[] args) throws Exception {
        new JFXPanel();
        Platform.setImplicitExit(false);
        FutureTask<Void> pruebas = new FutureTask<>(() -> {
            confirmarVacioSolicitaCodigo();
            confirmarLimpiaSinAutenticar();
            permiteConfigurarLaLongitud();
            cancelarVuelveAlLoginYBorraLaCaptura();
            cerrarVentanaBorraLaCaptura();
            retirarVistaBorraLaCaptura();
            nuevaVentanaConservaLaLimpiezaAlCerrar();
            return null;
        });
        try {
            Platform.runLater(pruebas);
            pruebas.get(30, TimeUnit.SECONDS);
            System.out.println("Pruebas de verificacion MFA superadas: 7.");
        } finally {
            Platform.exit();
        }
    }

    private static void confirmarVacioSolicitaCodigo() throws Exception {
        Escenario e = new Escenario();
        e.pulsar("btnConfirmar");
        comprobar(e.estado().contains("Introduce el código"), "Falta aviso de captura vacia.");
        comprobar(!e.vista.lookup("#btn1").isDisabled(), "El teclado debe estar habilitado.");
    }

    private static void confirmarLimpiaSinAutenticar() throws Exception {
        Escenario e = new Escenario();
        e.pulsar("btn0");
        e.pulsar("btn2");
        comprobar(e.mascara().equals("\u2022\u2022"), "El codigo debe estar enmascarado.");
        char[] captura = e.captura();
        e.pulsar("btnConfirmar");
        comprobarBorrado(captura);
        comprobar(e.mascara().isEmpty(), "Confirmar debe limpiar el codigo.");
        comprobar(e.estado().contains("aún no está disponible"), "Se simulo una validacion.");
        e.pulsar("btnConfirmar");
        comprobar(e.estado().contains("Introduce el código"), "Se reutilizo la captura anterior.");
    }

    private static void permiteConfigurarLaLongitud() throws Exception {
        Escenario e = new Escenario();
        e.pulsar("btn1");
        char[] anterior = e.captura();
        e.controlador.configurarLongitudMaxima(2);
        comprobarBorrado(anterior);
        e.pulsar("btn0");
        e.pulsar("btn1");
        e.pulsar("btn2");
        comprobar(e.mascara().length() == 2, "No se respeto el maximo configurado.");
        e.controlador.limpiarCodigo();
    }

    private static void cancelarVuelveAlLoginYBorraLaCaptura() throws Exception {
        Escenario e = new Escenario();
        Stage ventana = e.abrir();
        try {
            e.pulsar("btn9");
            char[] captura = e.captura();
            e.pulsar("btnCancelar");
            comprobarBorrado(captura);
            Parent inicio = ventana.getScene().getRoot();
            comprobar(inicio.lookup("#tfUsuario") != null, "Cancelar no regreso al login.");
            comprobar(inicio.lookup("#lbMascaraContrasena") != null, "El login esta incompleto.");
        } finally {
            ventana.close();
        }
    }

    private static void cerrarVentanaBorraLaCaptura() throws Exception {
        Escenario e = new Escenario();
        Stage ventana = e.abrir();
        e.pulsar("btn7");
        char[] captura = e.captura();
        ventana.close();
        comprobarBorrado(captura);
        comprobar(e.mascara().isEmpty(), "Cerrar conservo la mascara.");
    }

    private static void retirarVistaBorraLaCaptura() throws Exception {
        Escenario e = new Escenario();
        Scene escena = new Scene(e.vista);
        e.pulsar("btn5");
        char[] captura = e.captura();
        escena.setRoot(new javafx.scene.layout.VBox());
        comprobarBorrado(captura);
    }

    private static void nuevaVentanaConservaLaLimpiezaAlCerrar() throws Exception {
        Escenario e = new Escenario();
        Stage primera = e.abrir();
        primera.close();
        Scene escena = primera.getScene();
        primera.setScene(null);
        Stage segunda = new Stage();
        segunda.setScene(escena);
        segunda.show();
        e.pulsar("btn8");
        char[] captura = e.captura();
        segunda.close();
        comprobarBorrado(captura);
    }

    private static void comprobarBorrado(char[] captura) {
        for (char digito : captura) {
            comprobar(digito == '\0', "La captura no fue sobrescrita.");
        }
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) {
            throw new AssertionError(mensaje);
        }
    }

    private static final class Escenario {

        private final Parent vista;
        private final FXMLVerificacionMFAController controlador;
        private final FXMLTecladoMFAController teclado;

        private Escenario() throws Exception {
            FXMLLoader cargador = new FXMLLoader(getClass().getResource(
                    "/securevault/cliente/vista/FXMLVerificacionMFA.fxml"));
            vista = cargador.load();
            controlador = cargador.getController();
            teclado = (FXMLTecladoMFAController) cargador.getNamespace().get("tecladoController");
        }

        private void pulsar(String id) {
            ((Button) vista.lookup("#" + id)).fire();
        }

        private String estado() {
            return ((Label) vista.lookup("#lbEstado")).getText();
        }

        private String mascara() {
            return ((Label) vista.lookup("#lbCaptura")).getText();
        }

        private char[] captura() throws Exception {
            Field campo = FXMLTecladoMFAController.class.getDeclaredField("contenido");
            campo.setAccessible(true);
            return (char[]) campo.get(teclado);
        }

        private Stage abrir() {
            Stage ventana = new Stage();
            ventana.setScene(new Scene(vista));
            ventana.show();
            return ventana;
        }
    }
}
