package securevault.cliente.controlador;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.modelo.pojo.OrdenResumen;

public class FXMLConsultarOrdenesController {

    @FXML private Label lbTitulo;
    @FXML private Label lbEstado;
    @FXML private TableView<OrdenResumen> tvOrdenes;
    @FXML private TableColumn<OrdenResumen, String> colId;
    @FXML private TableColumn<OrdenResumen, String> colSolicitante;
    @FXML private TableColumn<OrdenResumen, String> colMonto;
    @FXML private TableColumn<OrdenResumen, String> colBeneficiario;
    @FXML private TableColumn<OrdenResumen, String> colEstado;
    @FXML private TableColumn<OrdenResumen, String> colFecha;
    @FXML private Button btnActualizar;
    @FXML private Button btnDetalle;
    private SecureVaultCliente aplicacion;
    private boolean ocupado;

    @FXML
    private void initialize() {
        colId.setCellValueFactory(f -> new ReadOnlyStringWrapper(Integer.toString(f.getValue().getId())));
        colSolicitante.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getSolicitante()));
        colMonto.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getMonto()));
        colBeneficiario.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getBeneficiario()));
        colEstado.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getEstado()));
        DateTimeFormatter formato = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm").withZone(ZoneId.systemDefault());
        colFecha.setCellValueFactory(f -> new ReadOnlyStringWrapper(formato.format(Instant.ofEpochMilli(f.getValue().getFecha()))));
        tvOrdenes.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
        tvOrdenes.setPlaceholder(new Label("No hay órdenes para mostrar."));
        tvOrdenes.getSelectionModel().selectedItemProperty().addListener((o, a, n) -> actualizarBotones());
        actualizarBotones();
    }

    public void configurar(SecureVaultCliente aplicacion, String rol, List<OrdenResumen> ordenes) {
        this.aplicacion = aplicacion;
        lbTitulo.setText("OPERADOR".equals(rol) ? "Mis órdenes" : "Órdenes pendientes");
        tvOrdenes.getItems().setAll(ordenes);
    }

    @FXML private void actualizar() { if (!ocupado && aplicacion != null) { aplicacion.actualizarOrdenes(); } }
    @FXML private void verDetalle() {
        OrdenResumen orden = tvOrdenes.getSelectionModel().getSelectedItem();
        if (!ocupado && orden != null && aplicacion != null) { aplicacion.abrirDetalle(orden); }
    }
    @FXML private void volver() { if (aplicacion != null) { aplicacion.volverMenu(); } }

    public void mostrarOrdenes(List<OrdenResumen> ordenes) {
        tvOrdenes.getItems().setAll(ordenes);
        mostrarEstado(ordenes.isEmpty() ? "No hay órdenes para mostrar." : "Órdenes consultadas: " + ordenes.size() + ".");
    }

    public void establecerOcupado(String mensaje) { ocupado = true; lbEstado.setText(mensaje); actualizarBotones(); }
    public void mostrarEstado(String mensaje) { ocupado = false; lbEstado.setText(mensaje); actualizarBotones(); }

    private void actualizarBotones() {
        tvOrdenes.setDisable(ocupado);
        btnActualizar.setDisable(ocupado);
        btnDetalle.setDisable(ocupado || tvOrdenes.getSelectionModel().getSelectedItem() == null);
    }

    public void limpiar() { tvOrdenes.getItems().clear(); }
}
