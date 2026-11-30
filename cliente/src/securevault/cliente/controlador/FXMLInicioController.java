package securevault.cliente.controlador;

import javafx.fxml.FXML;
import javafx.scene.control.Label;

public class FXMLInicioController {

    @FXML
    private Label lbNombre;

    @FXML
    private void initialize() {
        lbNombre.setText("SecureVault");
    }
}
