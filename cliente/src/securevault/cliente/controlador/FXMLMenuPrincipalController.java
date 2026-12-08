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
    @FXML
    private Button btnNuevaOrden;
    @FXML private Button btnConsultarOrdenes;
    @FXML private Button btnBitacora;
    private SecureVaultCliente aplicacion;

    public void configurar(SecureVaultCliente aplicacion, Sesion sesion) {
        this.aplicacion = aplicacion;
        lbUsuario.setText(sesion.getUsername());
        lbRol.setText(sesion.getRol());
        boolean permiteLlaves = !"AUDITOR".equals(sesion.getRol());
        btnCargarLlaves.setVisible(permiteLlaves);
        btnCargarLlaves.setManaged(permiteLlaves);
        boolean operador = "OPERADOR".equals(sesion.getRol());
        btnNuevaOrden.setVisible(operador);
        btnNuevaOrden.setManaged(operador);
        btnConsultarOrdenes.setVisible(permiteLlaves);
        btnConsultarOrdenes.setManaged(permiteLlaves);
        btnBitacora.setVisible("AUDITOR".equals(sesion.getRol()));
        btnBitacora.setManaged("AUDITOR".equals(sesion.getRol()));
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

    @FXML
    private void nuevaOrden() {
        if (aplicacion != null && !btnNuevaOrden.isDisabled()) { aplicacion.abrirRegistro(); }
    }

    public void habilitarRegistro(boolean habilitado) { btnNuevaOrden.setDisable(!habilitado); }

    @FXML private void consultarOrdenes() {
        if (aplicacion != null) { aplicacion.abrirConsulta(); }
    }

    @FXML private void consultarBitacora() {
        if (aplicacion != null) { aplicacion.abrirBitacora(); }
    }

    public void mostrarEstado(String mensaje) {
        btnCargarLlaves.setDisable(false);
        lbEstado.setText(mensaje);
    }
}
