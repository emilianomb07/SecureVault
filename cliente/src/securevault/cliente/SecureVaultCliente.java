package securevault.cliente;

import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import securevault.cliente.controlador.FXMLInicioController;

public class SecureVaultCliente extends Application {

    @Override
    public void start(Stage stage) throws IOException {
        FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLInicio.fxml"));
        Parent vista = cargador.load();
        FXMLInicioController controlador = cargador.getController();
        stage.setTitle("SecureVault");
        stage.setScene(new Scene(vista, 480, 600));
        stage.setMinWidth(400);
        stage.setMinHeight(620);
        stage.setOnHidden(evento -> controlador.limpiarCaptura());
        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
