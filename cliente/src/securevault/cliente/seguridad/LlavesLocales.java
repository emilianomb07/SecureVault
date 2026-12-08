package securevault.cliente.seguridad;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import securevault.cliente.configuracion.Configuracion;
import securevault.cliente.protocolo.Llaves;

public final class LlavesLocales implements AutoCloseable {

    private PrivateKey privada;
    private PublicKey publicaServidor;

    private LlavesLocales(PrivateKey privada, PublicKey publicaServidor) {
        this.privada = privada;
        this.publicaServidor = publicaServidor;
    }

    public static LlavesLocales cargar(Configuracion configuracion) throws IOException, GeneralSecurityException {
        PublicKey publica = Llaves.cargarPublica(configuracion.getLlavePublicaServidor());
        PrivateKey privada = Llaves.cargarPrivada(configuracion.getLlavePrivadaUsuario());
        return new LlavesLocales(privada, publica);
    }

    public PrivateKey getPrivada() {
        if (privada == null) { throw new IllegalStateException("Las llaves no estan cargadas."); }
        return privada;
    }

    public PublicKey getPublicaServidor() {
        if (publicaServidor == null) { throw new IllegalStateException("Las llaves no estan cargadas."); }
        return publicaServidor;
    }

    @Override
    public void close() {
        privada = null;
        publicaServidor = null;
    }
}
