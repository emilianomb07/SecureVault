package securevault.cliente;

import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import securevault.cliente.controlador.FXMLInicioSesionController;

public class SecureVaultCliente extends Application {

    @Override
    public void start(Stage stage) throws IOException {
        FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLInicioSesion.fxml"));
        Parent vista = cargador.load();
        FXMLInicioSesionController controlador = cargador.getController();
        stage.setTitle("SecureVault - Iniciar sesión");
        stage.setScene(new Scene(vista, 480, 480));
        stage.setMinWidth(400);
        stage.setMinHeight(500);
        stage.setOnHidden(evento -> controlador.limpiarContrasena());
        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
