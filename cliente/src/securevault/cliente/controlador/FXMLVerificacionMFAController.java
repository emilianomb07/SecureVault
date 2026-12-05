package securevault.cliente.controlador;

import java.io.IOException;
import javafx.beans.value.ChangeListener;
import javafx.event.EventHandler;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import javafx.stage.Window;
import javafx.stage.WindowEvent;

public class FXMLVerificacionMFAController {

    @FXML
    private VBox vbVerificacion;
    @FXML
    private FXMLTecladoMFAController tecladoController;
    @FXML
    private Label lbEstado;

    private final EventHandler<WindowEvent> alOcultar = evento -> limpiarCodigo();
    private final ChangeListener<Window> alCambiarVentana =
            (observable, anterior, actual) -> observarVentana(anterior, actual);

    @FXML
    private void initialize() {
        configurarLongitudMaxima(6);
        vbVerificacion.sceneProperty().addListener((observable, anterior, actual) -> {
            if (anterior != null) {
                limpiarCodigo();
                anterior.windowProperty().removeListener(alCambiarVentana);
                observarVentana(anterior.getWindow(), null);
            }
            if (actual != null) {
                actual.windowProperty().addListener(alCambiarVentana);
                observarVentana(null, actual.getWindow());
            }
        });
    }

    public void configurarLongitudMaxima(int longitudMaxima) {
        tecladoController.configurarLongitudMaxima(longitudMaxima);
        lbEstado.setText("");
    }

    public void limpiarCodigo() {
        tecladoController.limpiar();
    }

    @FXML
    private void confirmar() {
        if (tecladoController.estaVacio()) {
            lbEstado.setText("Introduce el código con el teclado virtual.");
            return;
        }
        limpiarCodigo();
        lbEstado.setText("El servicio de verificación aún no está disponible. Intenta más tarde.");
    }

    @FXML
    private void cancelar() {
        limpiarCodigo();
        Scene escena = vbVerificacion.getScene();
        if (escena == null) {
            return;
        }
        try {
            FXMLLoader cargador = new FXMLLoader(getClass().getResource(
                    "/securevault/cliente/vista/FXMLInicioSesion.fxml"));
            Parent inicio = cargador.load();
            FXMLInicioSesionController controlador = cargador.getController();
            escena.setRoot(inicio);
            if (escena.getWindow() instanceof Stage) {
                Stage ventana = (Stage) escena.getWindow();
                ventana.setTitle("SecureVault - Iniciar sesión");
                ventana.setOnHidden(evento -> controlador.limpiarContrasena());
            }
        } catch (IOException ex) {
            lbEstado.setText("No se pudo abrir el inicio de sesión. Intenta de nuevo.");
        }
    }

    private void observarVentana(Window anterior, Window actual) {
        if (anterior != null) {
            anterior.removeEventHandler(WindowEvent.WINDOW_HIDDEN, alOcultar);
            limpiarCodigo();
        }
        if (actual != null) {
            actual.addEventHandler(WindowEvent.WINDOW_HIDDEN, alOcultar);
        }
    }
}
