package securevault.cliente.controlador;

import java.util.Arrays;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.layout.VBox;
import securevault.cliente.seguridad.SecretoTemporal;

public class FXMLTecladoMFAController {

    @FXML
    private VBox vbTeclado;
    @FXML
    private Label lbCaptura;

    private char[] contenido = new char[0];
    private int cantidad;

    public void configurarLongitudMaxima(int longitudMaxima) {
        if (longitudMaxima <= 0) {
            throw new IllegalArgumentException("La longitud maxima debe ser positiva.");
        }
        limpiar();
        contenido = new char[longitudMaxima];
        vbTeclado.setDisable(false);
    }

    public boolean estaVacio() {
        return cantidad == 0;
    }

    public boolean estaCompleto() { return cantidad > 0 && cantidad == contenido.length; }

    public SecretoTemporal extraerSecreto() {
        if (estaVacio()) {
            throw new IllegalStateException("No hay un codigo capturado.");
        }

        char[] captura = Arrays.copyOf(contenido, cantidad);
        try {
            return new SecretoTemporal(captura);
        } finally {
            Arrays.fill(captura, '\0');
            limpiar();
        }
    }

    @FXML
    public void limpiar() {
        Arrays.fill(contenido, '\0');
        cantidad = 0;
        actualizarMascara();
    }

    @FXML
    private void ingresarDigito(ActionEvent evento) {
        if (cantidad < contenido.length) {
            Button boton = (Button) evento.getSource();
            contenido[cantidad++] = boton.getText().charAt(0);
            actualizarMascara();
        }
    }

    @FXML
    private void borrarUltimo() {
        if (cantidad > 0) {
            contenido[--cantidad] = '\0';
            actualizarMascara();
        }
    }

    private void actualizarMascara() {
        char[] mascara = new char[cantidad];
        Arrays.fill(mascara, '\u2022');
        lbCaptura.setText(new String(mascara));
    }
}
