package securevault.cliente.controlador;

import javafx.fxml.FXML;
import javafx.scene.control.Label;
import securevault.cliente.seguridad.SecretoTemporal;

public class FXMLInicioController {

    @FXML
    private FXMLTecladoMFAController tecladoMfaController;
    @FXML
    private Label lbEstado;

    @FXML
    private void initialize() {
        tecladoMfaController.configurarLongitudMaxima(6);
    }

    @FXML
    private void confirmarCaptura() {
        if (tecladoMfaController.estaVacio()) {
            lbEstado.setText("Introduce un código desde el teclado.");
            return;
        }

        try (SecretoTemporal secreto = tecladoMfaController.extraerSecreto()) {
            secreto.usar(contenido -> lbEstado.setText(
                    "Captura de " + contenido.length + " dígitos consumida y descartada."));
        }
    }

    @FXML
    private void cancelarCaptura() {
        limpiarCaptura();
        lbEstado.setText("Captura cancelada.");
    }

    public void limpiarCaptura() {
        tecladoMfaController.limpiar();
    }
}
