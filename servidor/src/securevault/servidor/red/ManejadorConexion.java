package securevault.servidor.red;

import java.net.Socket;

public final class ManejadorConexion implements Runnable {

    private final Socket socket;

    public ManejadorConexion(Socket socket) {
        this.socket = socket;
    }

    @Override
    public void run() {
    }
}
