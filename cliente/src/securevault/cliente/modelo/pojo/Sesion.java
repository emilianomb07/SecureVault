package securevault.cliente.modelo.pojo;

import securevault.cliente.protocolo.DatosSesion;

public final class Sesion implements AutoCloseable {

    private String token;
    private String username;
    private String rol;
    private int usuario;
    private long expiracion;

    public Sesion(DatosSesion.Acceso acceso) {
        token = acceso.token;
        usuario = acceso.usuario;
        username = acceso.username;
        rol = acceso.rol;
        expiracion = acceso.expiracion;
    }

    public String getToken() { return token; }
    public int getUsuario() { return usuario; }
    public String getUsername() { return username; }
    public String getRol() { return rol; }
    public long getExpiracion() { return expiracion; }
    public boolean estaVigente() { return token != null && expiracion > System.currentTimeMillis(); }

    @Override
    public void close() {
        token = null;
        usuario = 0;
        username = null;
        rol = null;
        expiracion = 0;
    }
}
