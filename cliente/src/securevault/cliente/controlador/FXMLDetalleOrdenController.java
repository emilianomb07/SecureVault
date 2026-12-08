package securevault.cliente.controlador;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.modelo.pojo.OrdenDetalle;
import securevault.cliente.modelo.pojo.OrdenResumen;
import securevault.cliente.modelo.pojo.DocumentoResumen;

public class FXMLDetalleOrdenController {

    @FXML private Label lbTitulo;
    @FXML private Label lbEstado;
    @FXML private TextArea taDetalle;
    @FXML private TableView<DocumentoResumen> tvRespaldos;
    @FXML private TableColumn<DocumentoResumen, String> colNombre;
    @FXML private TableColumn<DocumentoResumen, String> colTipo;
    @FXML private TableColumn<DocumentoResumen, String> colTamano;
    @FXML private Button btnAbrirDocumento;
    private SecureVaultCliente aplicacion;
    private boolean ocupado;

    @FXML
    private void initialize() {
        colNombre.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getNombre()));
        colTipo.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getTipo()));
        colTamano.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getTamano() + " bytes"));
        tvRespaldos.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
        tvRespaldos.getSelectionModel().selectedItemProperty().addListener((o, a, n) -> actualizarBotones());
        actualizarBotones();
    }

    public void configurar(SecureVaultCliente aplicacion, OrdenDetalle detalle) {
        this.aplicacion = aplicacion;
        OrdenResumen orden = detalle.getResumen();
        lbTitulo.setText("Orden " + orden.getId());
        DateTimeFormatter formato = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm").withZone(ZoneId.systemDefault());
        taDetalle.setText("Solicitante: " + orden.getSolicitante() + "\nMonto: " + orden.getMonto()
                + "\nBeneficiario: " + orden.getBeneficiario() + "\nEstado: " + orden.getEstado()
                + "\nFecha: " + formato.format(Instant.ofEpochMilli(orden.getFecha()))
                + "\n\nDescripción:\n" + detalle.getDescripcion());
        tvRespaldos.getItems().setAll(detalle.getDocumentos());
    }

    @FXML private void abrirDocumento() {
        DocumentoResumen documento = tvRespaldos.getSelectionModel().getSelectedItem();
        if (!ocupado && documento != null && aplicacion != null) { aplicacion.abrirDocumento(documento); }
    }
    @FXML private void volver() { if (aplicacion != null) { aplicacion.volverConsulta(); } }

    public void establecerOcupado(String mensaje) { ocupado = true; lbEstado.setText(mensaje); actualizarBotones(); }
    public void mostrarEstado(String mensaje) { ocupado = false; lbEstado.setText(mensaje); actualizarBotones(); }
    private void actualizarBotones() {
        tvRespaldos.setDisable(ocupado);
        btnAbrirDocumento.setDisable(ocupado || tvRespaldos.getSelectionModel().getSelectedItem() == null);
    }
    public void limpiar() { tvRespaldos.getItems().clear(); taDetalle.clear(); }
}
