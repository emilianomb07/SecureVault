package securevault.cliente;

import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;

public class SecureVaultCliente extends Application {

    @Override
    public void start(Stage stage) throws IOException {
        Parent vista = FXMLLoader.load(getClass().getResource("vista/FXMLInicio.fxml"));
        stage.setTitle("SecureVault");
        stage.setScene(new Scene(vista, 480, 240));
        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
