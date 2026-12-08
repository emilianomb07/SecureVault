package securevault.cliente.controlador;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.List;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.modelo.pojo.RegistroBitacora;

public class FXMLBitacoraController {

    @FXML private TableView<RegistroBitacora> tvBitacora;
    @FXML private TableColumn<RegistroBitacora, String> colId;
    @FXML private TableColumn<RegistroBitacora, String> colFecha;
    @FXML private TableColumn<RegistroBitacora, String> colUsuario;
    @FXML private TableColumn<RegistroBitacora, String> colAccion;
    @FXML private TableColumn<RegistroBitacora, String> colRecurso;
    @FXML private TableColumn<RegistroBitacora, String> colResultado;
    @FXML private TextArea taDetalleEvento;
    @FXML private Button btnActualizarBitacora;
    @FXML private Label lbEstado;
    private SecureVaultCliente aplicacion;
    private boolean ocupado;
    private final DateTimeFormatter formato = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    @FXML
    private void initialize() {
        colId.setCellValueFactory(f -> new ReadOnlyStringWrapper(Long.toString(f.getValue().getIdEvento())));
        colFecha.setCellValueFactory(f -> new ReadOnlyStringWrapper(fecha(f.getValue().getFechaEvento())));
        colUsuario.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getUsernameActor()));
        colAccion.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getAccion()));
        colRecurso.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getRecurso()));
        colResultado.setCellValueFactory(f -> new ReadOnlyStringWrapper(f.getValue().getResultado()));
        tvBitacora.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
        tvBitacora.setPlaceholder(new Label("No hay registros para mostrar."));
        tvBitacora.getSelectionModel().selectedItemProperty().addListener((o, a, n) -> mostrarDetalle(n));
    }

    public void configurar(SecureVaultCliente aplicacion) { this.aplicacion = aplicacion; }

    private String fecha(String valor) {
        try { return formato.format(Instant.parse(valor)); }
        catch (DateTimeParseException ex) { return valor; }
    }

    private void mostrarDetalle(RegistroBitacora r) {
        taDetalleEvento.setText(r == null ? "" : "ID: " + r.getIdEvento() + "\nFecha original: " + r.getFechaEvento()
                + "\nID de usuario: " + (r.getIdUsuario() == null ? "Sin usuario identificado" : r.getIdUsuario())
                + "\nUsuario: " + r.getUsernameActor() + "\nAcción: " + r.getAccion() + "\nRecurso: " + r.getRecurso()
                + "\nResultado: " + r.getResultado() + "\n\nDetalle:\n" + r.getDetalle()
                + "\n\nHash anterior:\n" + r.getHashAnterior() + "\n\nHash actual:\n" + r.getHashActual());
    }

    @FXML private void actualizar() {
        if (!ocupado && aplicacion != null) { aplicacion.actualizarBitacora(); }
    }

    @FXML private void volver() {
        if (aplicacion != null) { aplicacion.volverMenu(); }
    }

    public void mostrarRegistros(List<RegistroBitacora> registros) {
        tvBitacora.getSelectionModel().clearSelection();
        tvBitacora.getItems().setAll(registros);
        taDetalleEvento.clear();
        mostrarEstado(registros.isEmpty() ? "No hay registros para mostrar." : "Registros consultados: " + registros.size() + ".");
    }

    public void establecerOcupado() {
        ocupado = true;
        btnActualizarBitacora.setDisable(true);
        lbEstado.setText("Consultando bitácora...");
    }

    public void mostrarEstado(String mensaje) {
        ocupado = false;
        btnActualizarBitacora.setDisable(false);
        lbEstado.setText(mensaje);
    }

    public void limpiar() { tvBitacora.getItems().clear(); taDetalleEvento.clear(); }
}
