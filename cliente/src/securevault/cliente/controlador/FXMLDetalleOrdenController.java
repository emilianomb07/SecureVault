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
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.modelo.pojo.OrdenDetalle;
import securevault.cliente.modelo.pojo.OrdenResumen;
import securevault.cliente.modelo.pojo.DocumentoResumen;
import securevault.cliente.modelo.pojo.Sesion;
import securevault.cliente.modelo.pojo.Decision;

public class FXMLDetalleOrdenController {

    @FXML private Label lbTitulo;
    @FXML private Label lbEstado;
    @FXML private TextArea taDetalle;
    @FXML private TableView<DocumentoResumen> tvRespaldos;
    @FXML private TableColumn<DocumentoResumen, String> colNombre;
    @FXML private TableColumn<DocumentoResumen, String> colTipo;
    @FXML private TableColumn<DocumentoResumen, String> colTamano;
    @FXML private Button btnAbrirDocumento;
    @FXML private HBox hbResolucion;
    @FXML private VBox vbConfirmacionResolucion;
    @FXML private Label lbConfirmacionResolucion;
    @FXML private Button btnAutorizar;
    @FXML private Button btnRechazar;
    @FXML private Button btnSolicitarCodigo;
    @FXML private Button btnSeguirRevisando;
    private SecureVaultCliente aplicacion;
    private boolean ocupado;
    private boolean puedeResolver;
    private boolean firmaInvalida;
    private Decision decision;
    private OrdenResumen orden;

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
        orden = detalle.getResumen();
        lbTitulo.setText("Orden " + orden.getId());
        DateTimeFormatter formato = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm").withZone(ZoneId.systemDefault());
        taDetalle.setText("Solicitante: " + orden.getSolicitante() + "\nMonto: " + orden.getMonto()
                + "\nBeneficiario: " + orden.getBeneficiario() + "\nEstado: " + orden.getEstado()
                + "\nFecha: " + formato.format(Instant.ofEpochMilli(orden.getFecha()))
                + "\n\nDescripción:\n" + detalle.getDescripcion());
        tvRespaldos.getItems().setAll(detalle.getDocumentos());
    }

    public void configurarResolucion(Sesion sesion, boolean llavesCargadas) {
        boolean autorizador = "AUTORIZADOR".equals(sesion.getRol());
        hbResolucion.setVisible(autorizador);
        hbResolucion.setManaged(autorizador);
        puedeResolver = autorizador && llavesCargadas && "PENDIENTE".equals(orden.getEstado())
                && !orden.getSolicitante().equals(sesion.getUsername());
        if (autorizador && orden.getSolicitante().equals(sesion.getUsername())) {
            lbEstado.setText("No puedes resolver una orden que tú registraste.");
        } else if (autorizador && !llavesCargadas) {
            lbEstado.setText("Carga tus llaves desde el menú para resolver esta orden.");
        }
        actualizarBotones();
    }

    @FXML private void autorizar() { confirmarDecision(Decision.AUTORIZAR); }
    @FXML private void rechazar() { confirmarDecision(Decision.RECHAZAR); }
    private void confirmarDecision(Decision seleccionada) {
        if (ocupado || !puedeResolver || (firmaInvalida && seleccionada == Decision.AUTORIZAR)) { return; }
        decision = seleccionada;
        lbConfirmacionResolucion.setText("¿" + (decision == Decision.AUTORIZAR ? "Autorizar" : "Rechazar")
                + " la orden " + orden.getId() + " por " + orden.getMonto() + " a favor de " + orden.getBeneficiario() + "?");
        vbConfirmacionResolucion.setVisible(true);
        vbConfirmacionResolucion.setManaged(true);
        actualizarBotones();
    }
    @FXML private void seguirRevisando() {
        if (ocupado) { return; }
        decision = null;
        vbConfirmacionResolucion.setVisible(false);
        vbConfirmacionResolucion.setManaged(false);
        actualizarBotones();
    }
    @FXML private void solicitarCodigo() {
        if (!ocupado && decision != null && aplicacion != null) { aplicacion.solicitarCodigoResolucion(decision); }
    }
    public void marcarFirmaInvalida() { firmaInvalida = true; actualizarBotones(); }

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
        btnAutorizar.setDisable(ocupado || !puedeResolver || firmaInvalida || decision != null);
        btnRechazar.setDisable(ocupado || !puedeResolver || decision != null);
        btnSolicitarCodigo.setDisable(ocupado || decision == null);
        btnSeguirRevisando.setDisable(ocupado);
    }
    public void limpiar() { tvRespaldos.getItems().clear(); taDetalle.clear(); }
}
