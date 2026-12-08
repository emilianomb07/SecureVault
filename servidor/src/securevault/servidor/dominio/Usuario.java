package securevault.servidor.dominio;

public final class Usuario {

    private final int id;
    private final String username;
    private final String correo;
    private final String rol;
    private final String hash;
    private final String sal;

    public Usuario(int id, String username, String correo, String rol, String hash, String sal) {
        this.id = id;
        this.username = username;
        this.correo = correo;
        this.rol = rol;
        this.hash = hash;
        this.sal = sal;
    }

    public int getId() { return id; }
    public String getUsername() { return username; }
    public String getCorreo() { return correo; }
    public String getRol() { return rol; }
    public String getHash() { return hash; }
    public String getSal() { return sal; }
}
