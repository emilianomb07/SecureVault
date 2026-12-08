package securevault.cliente.controlador;

import java.util.Arrays;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.Button;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.seguridad.SecretoTemporal;

public class FXMLInicioSesionController {

    @FXML
    private VBox vbInicioSesion;
    @FXML
    private TextField tfUsuario;
    @FXML
    private StackPane pnContrasena;
    @FXML
    private Label lbMascaraContrasena;
    @FXML
    private Label lbErrorUsuario;
    @FXML
    private Label lbErrorContrasena;
    @FXML
    private Label lbEstado;
    @FXML
    private Button btnContinuar;
    private SecureVaultCliente aplicacion;
    private boolean enCurso;

    private char[] contrasena = new char[32];
    private int cantidad;

    @FXML
    private void initialize() {
        vbInicioSesion.addEventFilter(KeyEvent.KEY_PRESSED, evento -> {
            if (evento.getCode() == KeyCode.ENTER) {
                continuar();
                evento.consume();
            }
        });
        tfUsuario.textProperty().addListener((observable, anterior, actual) -> {
            lbErrorUsuario.setText("");
            lbEstado.setText("");
        });
        pnContrasena.focusedProperty().addListener((observable, anterior, enfocado) ->
                pnContrasena.setStyle("-fx-border-color: "
                        + (enfocado ? "#0078d7" : "#9c9c9c")
                        + "; -fx-border-width: 2; -fx-background-color: white;"));
    }

    @FXML
    private void continuar() {
        if (enCurso) { return; }
        boolean faltaUsuario = tfUsuario.getText().trim().isEmpty();
        boolean faltaContrasena = cantidad == 0;
        lbErrorUsuario.setText(faltaUsuario ? "Introduce tu nombre de usuario." : "");
        lbErrorContrasena.setText(faltaContrasena ? "Introduce tu contraseña." : "");
        lbEstado.setText("");

        if (faltaUsuario || faltaContrasena) {
            if (faltaUsuario) {
                tfUsuario.requestFocus();
            } else {
                pnContrasena.requestFocus();
            }
            return;
        }

        if (tfUsuario.getText().trim().length() > 50 || cantidad > 1024) {
            lbEstado.setText("El usuario admite hasta 50 caracteres y la contraseña hasta 1024.");
            return;
        }
        if (aplicacion == null) {
            limpiarContrasena();
            lbEstado.setText("El servicio de acceso aún no está disponible. Intenta más tarde.");
            pnContrasena.requestFocus();
            return;
        }
        char[] captura = Arrays.copyOf(contrasena, cantidad);
        SecretoTemporal secreto;
        try { secreto = new SecretoTemporal(captura); }
        finally { Arrays.fill(captura, '\0'); limpiarContrasena(); }
        enCurso = true;
        btnContinuar.setDisable(true);
        tfUsuario.setDisable(true);
        pnContrasena.setDisable(true);
        lbEstado.setText("Verificando credenciales...");
        aplicacion.iniciar(tfUsuario.getText().trim(), secreto);
    }

    public void configurar(SecureVaultCliente aplicacion) { this.aplicacion = aplicacion; }

    public void mostrarEstado(String mensaje) {
        enCurso = false;
        btnContinuar.setDisable(false);
        tfUsuario.setDisable(false);
        pnContrasena.setDisable(false);
        lbEstado.setText(mensaje);
    }

    @FXML
    private void enfocarContrasena() {
        pnContrasena.requestFocus();
    }

    @FXML
    private void capturarContrasena(KeyEvent evento) {
        if (!pnContrasena.isDisabled() && !esAtajo(evento)) {
            String caracteres = evento.getCharacter();
            for (int posicion = 0; posicion < caracteres.length();) {
                int caracter = caracteres.codePointAt(posicion);
                int longitud = Character.charCount(caracter);
                boolean sustitutoAislado = longitud == 1
                        && Character.isSurrogate(caracteres.charAt(posicion));
                if (!Character.isISOControl(caracter) && !sustitutoAislado) {
                    asegurarCapacidad(cantidad + longitud);
                    Character.toChars(caracter, contrasena, cantidad);
                    cantidad += longitud;
                }
                posicion += longitud;
            }
            if (cantidad > 0) {
                lbErrorContrasena.setText("");
                lbEstado.setText("");
            }
            actualizarMascara();
        }
        evento.consume();
    }

    @FXML
    private void procesarTeclaContrasena(KeyEvent evento) {
        if (esAtajo(evento)) {
            evento.consume();
        } else if (evento.getCode() == KeyCode.BACK_SPACE) {
            if (!pnContrasena.isDisabled() && cantidad > 0) {
                int longitud = Character.charCount(Character.codePointBefore(contrasena, cantidad));
                Arrays.fill(contrasena, cantidad - longitud, cantidad, '\0');
                cantidad -= longitud;
                lbErrorContrasena.setText("");
                lbEstado.setText("");
                actualizarMascara();
            }
            evento.consume();
        }
    }

    public void limpiarContrasena() {
        Arrays.fill(contrasena, '\0');
        cantidad = 0;
        actualizarMascara();
    }

    private void asegurarCapacidad(int capacidad) {
        if (capacidad > contrasena.length) {
            char[] anterior = contrasena;
            contrasena = Arrays.copyOf(anterior, Math.max(capacidad, anterior.length * 2));
            Arrays.fill(anterior, '\0');
        }
    }

    private boolean esAtajo(KeyEvent evento) {
        return evento.isMetaDown() || (evento.isControlDown() && !evento.isAltDown());
    }

    private void actualizarMascara() {
        char[] mascara = new char[Character.codePointCount(contrasena, 0, cantidad)];
        Arrays.fill(mascara, '\u2022');
        lbMascaraContrasena.setText(new String(mascara));
    }
}
