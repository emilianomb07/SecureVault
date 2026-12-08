package securevault.cliente.controlador;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.modelo.pojo.DocumentoAdjunto;
import securevault.cliente.modelo.pojo.OrdenRegistro;

public class FXMLRegistrarOrdenController {

    @FXML private VBox vbFormulario;
    @FXML private VBox vbConfirmacion;
    @FXML private TextField tfMonto;
    @FXML private TextField tfBeneficiario;
    @FXML private TextArea taDescripcion;
    @FXML private TextArea taResumen;
    @FXML private TableView<DocumentoAdjunto> tvDocumentos;
    @FXML private TableColumn<DocumentoAdjunto, String> colNombre;
    @FXML private TableColumn<DocumentoAdjunto, String> colTipo;
    @FXML private TableColumn<DocumentoAdjunto, String> colTamano;
    @FXML private Label lbEstado;
    @FXML private Button btnEnviar;
    @FXML private Button btnEditar;
    @FXML private Button btnCancelar;

    private final ObservableList<DocumentoAdjunto> documentos = FXCollections.observableArrayList();
    private SecureVaultCliente aplicacion;
    private OrdenRegistro pendiente;
    private boolean ocupado;

    @FXML
    private void initialize() {
        tvDocumentos.setItems(documentos);
        colNombre.setCellValueFactory(fila -> new ReadOnlyStringWrapper(fila.getValue().getNombre()));
        colTipo.setCellValueFactory(fila -> new ReadOnlyStringWrapper(fila.getValue().getTipo().toUpperCase(java.util.Locale.ROOT)));
        colTamano.setCellValueFactory(fila -> new ReadOnlyStringWrapper(
                Integer.toString(fila.getValue().getTamanoBytes()) + " bytes"));
        tvDocumentos.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
        tvDocumentos.setPlaceholder(new Label("Agrega de uno a cinco documentos."));
    }

    public void configurar(SecureVaultCliente aplicacion) { this.aplicacion = aplicacion; }

    @FXML
    private void seleccionarDocumentos() {
        if (ocupado || aplicacion == null) { return; }
        FileChooser selector = new FileChooser();
        selector.setTitle("Seleccionar documentos de respaldo");
        selector.getExtensionFilters().add(new FileChooser.ExtensionFilter("PDF, JPG y PNG",
                "*.pdf", "*.PDF", "*.jpg", "*.JPG", "*.jpeg", "*.JPEG", "*.png", "*.PNG"));
        List<File> seleccionados = selector.showOpenMultipleDialog(tvDocumentos.getScene().getWindow());
        if (seleccionados == null || seleccionados.isEmpty()) { return; }
        List<Path> rutas = new ArrayList<>();
        for (File archivo : seleccionados) { rutas.add(archivo.toPath()); }
        agregarDocumentos(rutas);
    }

    public void agregarDocumentos(List<Path> rutas) {
        if (ocupado || aplicacion == null || rutas == null || rutas.isEmpty()) { return; }
        if (documentos.size() + rutas.size() > 5) {
            mostrarEstado("Puedes adjuntar como máximo cinco documentos.");
            return;
        }
        establecerOcupado(true, "Leyendo documentos...");
        aplicacion.leerDocumentos(new ArrayList<>(rutas));
    }

    public void incorporarDocumentos(List<DocumentoAdjunto> nuevos) {
        documentos.addAll(nuevos);
        mostrarEstado("Documentos adjuntados: " + documentos.size() + ".");
    }

    @FXML
    private void quitarDocumento() {
        if (ocupado) { return; }
        DocumentoAdjunto seleccionado = tvDocumentos.getSelectionModel().getSelectedItem();
        if (seleccionado != null) { documentos.remove(seleccionado); }
    }

    @FXML
    private void revisarOrden() {
        if (ocupado) { return; }
        try {
            pendiente = new OrdenRegistro(tfMonto.getText(), tfBeneficiario.getText(), taDescripcion.getText(), documentos);
            StringBuilder resumen = new StringBuilder("Monto: ").append(pendiente.getMonto())
                    .append("\nBeneficiario: ").append(pendiente.getBeneficiario())
                    .append("\nDescripción: ").append(pendiente.getDescripcion()).append("\n\nDocumentos:");
            for (DocumentoAdjunto doc : pendiente.getDocumentos()) {
                resumen.append("\n").append(doc.getNombre()).append(" (").append(doc.getTamanoBytes()).append(" bytes)");
            }
            taResumen.setText(resumen.toString());
            vbFormulario.setVisible(false);
            vbFormulario.setManaged(false);
            vbConfirmacion.setVisible(true);
            vbConfirmacion.setManaged(true);
            lbEstado.setText("Revisa la información antes de firmar y enviar.");
        } catch (IllegalArgumentException ex) { mostrarEstado(ex.getMessage()); }
    }

    @FXML
    private void enviarOrden() {
        if (ocupado || pendiente == null || aplicacion == null) { return; }
        establecerOcupado(true, "Firmando y enviando la orden...");
        aplicacion.registrarOrden(pendiente);
    }

    @FXML
    private void seguirEditando() {
        if (ocupado) { return; }
        pendiente = null;
        vbConfirmacion.setVisible(false);
        vbConfirmacion.setManaged(false);
        vbFormulario.setVisible(true);
        vbFormulario.setManaged(true);
        lbEstado.setText("");
    }

    @FXML
    private void cancelar() {
        if (!ocupado && aplicacion != null) { aplicacion.cancelarRegistro(); }
    }

    public void mostrarEstado(String mensaje) { establecerOcupado(false, mensaje); }

    private void establecerOcupado(boolean ocupado, String mensaje) {
        this.ocupado = ocupado;
        vbFormulario.setDisable(ocupado);
        btnEnviar.setDisable(ocupado);
        btnEditar.setDisable(ocupado);
        btnCancelar.setDisable(ocupado);
        lbEstado.setText(mensaje);
    }

    public void limpiar() {
        documentos.clear();
        pendiente = null;
        tfMonto.clear();
        tfBeneficiario.clear();
        taDescripcion.clear();
        taResumen.clear();
    }
}
