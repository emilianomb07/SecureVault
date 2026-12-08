package securevault.cliente.controlador;

import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.modelo.pojo.Sesion;

public class FXMLMenuPrincipalController {

    @FXML
    private Label lbUsuario;
    @FXML
    private Label lbRol;
    @FXML
    private Label lbEstado;
    @FXML
    private Button btnCargarLlaves;
    private SecureVaultCliente aplicacion;

    public void configurar(SecureVaultCliente aplicacion, Sesion sesion) {
        this.aplicacion = aplicacion;
        lbUsuario.setText(sesion.getUsername());
        lbRol.setText(sesion.getRol());
        boolean permiteLlaves = !"AUDITOR".equals(sesion.getRol());
        btnCargarLlaves.setVisible(permiteLlaves);
        btnCargarLlaves.setManaged(permiteLlaves);
    }

    @FXML
    private void cargarLlaves() {
        if (aplicacion == null || btnCargarLlaves.isDisabled()) { return; }
        btnCargarLlaves.setDisable(true);
        lbEstado.setText("Cargando llaves...");
        aplicacion.cargarLlaves();
    }

    @FXML
    private void cerrarSesion() {
        if (aplicacion != null) { aplicacion.cerrarSesion(); }
    }

    public void mostrarEstado(String mensaje) {
        btnCargarLlaves.setDisable(false);
        lbEstado.setText(mensaje);
    }
}
