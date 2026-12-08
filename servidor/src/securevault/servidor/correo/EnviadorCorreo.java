package securevault.servidor.correo;

import jakarta.mail.Message;
import jakarta.mail.MessagingException;
import jakarta.mail.Session;
import jakarta.mail.Transport;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.util.ByteArrayDataSource;
import jakarta.activation.DataHandler;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Date;
import java.util.Properties;
import securevault.servidor.configuracion.Configuracion;

public class EnviadorCorreo {

    private final Configuracion configuracion;

    public EnviadorCorreo(Configuracion configuracion) {
        this.configuracion = configuracion;
    }

    public void enviar(String destinatario, char[] codigo) throws MessagingException {
        Properties propiedades = new Properties();
        propiedades.setProperty("mail.smtp.auth", "true");
        propiedades.setProperty("mail.smtp.ssl.checkserveridentity", "true");
        propiedades.setProperty("mail.smtp.ssl.protocols", "TLSv1.2");
        propiedades.setProperty("mail.smtp.connectiontimeout", "10000");
        propiedades.setProperty("mail.smtp.timeout", "10000");
        propiedades.setProperty("mail.smtp.writetimeout", "10000");
        boolean ssl = configuracion.isSmtpSsl();
        propiedades.setProperty("mail.smtp.ssl.enable", Boolean.toString(ssl));
        propiedades.setProperty("mail.smtp.starttls.enable", Boolean.toString(!ssl));
        propiedades.setProperty("mail.smtp.starttls.required", Boolean.toString(!ssl));
        Session sesion = Session.getInstance(propiedades);
        MimeMessage mensaje = new MimeMessage(sesion);
        mensaje.setFrom(new InternetAddress(configuracion.getSmtpUsuario(), true));
        mensaje.setRecipient(Message.RecipientType.TO, new InternetAddress(destinatario, true));
        mensaje.setSubject("SecureVault - Codigo de verificacion", "UTF-8");
        mensaje.setSentDate(new Date());
        byte[] prefijo = "Tu codigo de verificacion es: ".getBytes(StandardCharsets.UTF_8);
        byte[] sufijo = ("\nVigencia: " + configuracion.getCodigoMinutos() + " minutos.")
                .getBytes(StandardCharsets.UTF_8);
        byte[] cuerpo = new byte[prefijo.length + codigo.length + sufijo.length];
        System.arraycopy(prefijo, 0, cuerpo, 0, prefijo.length);
        for (int i = 0; i < codigo.length; i++) { cuerpo[prefijo.length + i] = (byte) codigo[i]; }
        System.arraycopy(sufijo, 0, cuerpo, prefijo.length + codigo.length, sufijo.length);
        try {
            mensaje.setDataHandler(new DataHandler(new ByteArrayDataSource(cuerpo, "text/plain; charset=UTF-8")));
            mensaje.saveChanges();
            try (Transport transporte = sesion.getTransport("smtp")) {
                transporte.connect(configuracion.getSmtpHost(), configuracion.getSmtpPuerto(),
                        configuracion.getSmtpUsuario(), configuracion.getSmtpPassword());
                transporte.sendMessage(mensaje, mensaje.getAllRecipients());
            }
        } finally {
            Arrays.fill(cuerpo, (byte) 0);
        }
    }
}
