package securevault.cliente.controlador;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.ArrayList;
import javafx.beans.property.ReadOnlyStringWrapper;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.modelo.pojo.RegistroBitacora;
import securevault.cliente.modelo.pojo.ResultadoAuditoria;

public class FXMLBitacoraController {

    @FXML private TableView<RegistroBitacora> tvBitacora;
    @FXML private TableColumn<RegistroBitacora, String> colId;
    @FXML private TableColumn<RegistroBitacora, String> colFecha;
    @FXML private TableColumn<RegistroBitacora, String> colUsuario;
    @FXML private TableColumn<RegistroBitacora, String> colAccion;
    @FXML private TableColumn<RegistroBitacora, String> colRecurso;
    @FXML private TableColumn<RegistroBitacora, String> colResultado;
    @FXML private TableColumn<RegistroBitacora, String> colIntegridad;
    @FXML private TextArea taDetalleEvento;
    @FXML private Button btnActualizarBitacora;
    @FXML private Button btnValidarBitacora;
    @FXML private Label lbEstado;
    private SecureVaultCliente aplicacion;
    private boolean ocupado;
    private final Map<Long, ResultadoAuditoria> resultados = new HashMap<>();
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
        colIntegridad.setCellValueFactory(f -> {
            ResultadoAuditoria resultado = resultados.get(f.getValue().getIdEvento());
            return new ReadOnlyStringWrapper(resultado == null ? "Sin validar" : resultado.esValido() ? "Válido" : "Inválido");
        });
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
                + "\n\nHash anterior:\n" + r.getHashAnterior() + "\n\nHash actual:\n" + r.getHashActual()
                + detalleIntegridad(r));
    }

    private String detalleIntegridad(RegistroBitacora registro) {
        ResultadoAuditoria resultado = resultados.get(registro.getIdEvento());
        if (resultado == null) { return "\n\nIntegridad: Sin validar"; }
        return resultado.esValido() ? "\n\nIntegridad: Válido"
                : "\n\nIntegridad: Inválido\nMotivo: " + resultado.getMotivo();
    }

    @FXML private void actualizar() {
        if (!ocupado && aplicacion != null) { aplicacion.actualizarBitacora(); }
    }

    @FXML private void validar() {
        if (!ocupado && aplicacion != null) { aplicacion.validarBitacora(); }
    }

    @FXML private void volver() {
        if (aplicacion != null) { aplicacion.volverMenu(); }
    }

    public void mostrarRegistros(List<RegistroBitacora> registros) {
        resultados.clear();
        tvBitacora.getSelectionModel().clearSelection();
        tvBitacora.getItems().setAll(registros);
        tvBitacora.refresh();
        taDetalleEvento.clear();
        mostrarEstado(registros.isEmpty() ? "No hay registros para mostrar." : "Registros consultados: " + registros.size() + ".");
    }

    public void mostrarAuditoria(List<ResultadoAuditoria> auditoria) {
        resultados.clear();
        List<RegistroBitacora> registros = new ArrayList<>();
        long invalidos = 0;
        for (ResultadoAuditoria resultado : auditoria) {
            RegistroBitacora registro = resultado.getRegistro();
            resultados.put(registro.getIdEvento(), resultado);
            registros.add(registro);
            if (!resultado.esValido()) { invalidos++; }
        }
        tvBitacora.getSelectionModel().clearSelection();
        tvBitacora.getItems().setAll(registros);
        tvBitacora.refresh();
        taDetalleEvento.clear();
        mostrarEstado((invalidos == 0 ? "Auditoría finalizada. " : "Alerta: se detectaron inconsistencias. ")
                + "Revisados: " + auditoria.size() + ". Válidos: " + (auditoria.size() - invalidos) + ". Inválidos: " + invalidos + ".");
        if (invalidos > 0) { lbEstado.setStyle("-fx-text-fill: #a22020;"); }
    }

    public void establecerOcupado(String mensaje) {
        ocupado = true;
        btnActualizarBitacora.setDisable(true);
        btnValidarBitacora.setDisable(true);
        lbEstado.setStyle("");
        lbEstado.setText(mensaje);
    }

    public void mostrarEstado(String mensaje) {
        ocupado = false;
        btnActualizarBitacora.setDisable(false);
        btnValidarBitacora.setDisable(false);
        lbEstado.setStyle("");
        lbEstado.setText(mensaje);
    }

    public void limpiar() { resultados.clear(); tvBitacora.getItems().clear(); taDetalleEvento.clear(); }
}
