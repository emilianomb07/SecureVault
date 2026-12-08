package securevault.cliente;

import java.io.IOException;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Collections;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.function.Consumer;
import javafx.animation.PauseTransition;
import javafx.concurrent.Task;
import javafx.scene.control.Alert;
import javafx.util.Duration;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.stage.Stage;
import securevault.cliente.controlador.FXMLInicioSesionController;
import securevault.cliente.controlador.FXMLVerificacionMFAController;
import securevault.cliente.controlador.FXMLMenuPrincipalController;
import securevault.cliente.controlador.FXMLRegistrarOrdenController;
import securevault.cliente.controlador.FXMLConsultarOrdenesController;
import securevault.cliente.controlador.FXMLDetalleOrdenController;
import securevault.cliente.controlador.FXMLBitacoraController;
import securevault.cliente.modelo.pojo.DocumentoAdjunto;
import securevault.cliente.modelo.pojo.OrdenRegistro;
import securevault.cliente.modelo.pojo.OrdenResumen;
import securevault.cliente.modelo.pojo.OrdenDetalle;
import securevault.cliente.modelo.pojo.Decision;
import securevault.cliente.modelo.pojo.DocumentoResumen;
import securevault.cliente.modelo.pojo.DocumentoDescargado;
import securevault.cliente.utilidades.DocumentosTemporales;
import securevault.cliente.modelo.servicio.ServicioOrdenes;
import securevault.cliente.modelo.servicio.ErrorOrdenException;
import securevault.cliente.modelo.servicio.ServicioBitacora;
import securevault.cliente.modelo.servicio.ErrorBitacoraException;
import securevault.cliente.modelo.pojo.Sesion;
import securevault.cliente.modelo.servicio.ServicioSesion;
import securevault.cliente.modelo.servicio.ErrorSesionException;
import securevault.cliente.red.ErrorProxyException;
import securevault.cliente.seguridad.LlavesLocales;
import securevault.cliente.seguridad.SecretoTemporal;

public class SecureVaultCliente extends Application {

    private final ServicioSesion servicio;
    private final ServicioOrdenes servicioOrdenes;
    private final ServicioBitacora servicioBitacora;
    private final DocumentosTemporales temporales;
    private final ExecutorService tareas = Executors.newSingleThreadExecutor();
    private final PauseTransition expiracion = new PauseTransition();
    private Stage ventana;
    private FXMLInicioSesionController login;
    private FXMLVerificacionMFAController mfa;
    private FXMLMenuPrincipalController menu;
    private FXMLRegistrarOrdenController registro;
    private FXMLConsultarOrdenesController consulta;
    private FXMLDetalleOrdenController detalle;
    private FXMLBitacoraController bitacora;
    private OrdenDetalle ordenAbierta;
    private Decision decisionResolucion;
    private boolean firmaSolicitanteInvalida;
    private List<OrdenResumen> ultimasOrdenes = Collections.emptyList();
    private Sesion sesion;
    private LlavesLocales llaves;
    private String desafio;
    private volatile long versionVista;
    private volatile boolean cerrada;

    public SecureVaultCliente() { this(new ServicioSesion()); }

    public SecureVaultCliente(ServicioSesion servicio) { this(servicio, new ServicioOrdenes()); }

    public SecureVaultCliente(ServicioSesion servicio, ServicioOrdenes servicioOrdenes) {
        this(servicio, servicioOrdenes, new DocumentosTemporales());
    }

    public SecureVaultCliente(ServicioSesion servicio, ServicioOrdenes servicioOrdenes, DocumentosTemporales temporales) {
        this(servicio, servicioOrdenes, temporales, new ServicioBitacora());
    }

    public SecureVaultCliente(ServicioSesion servicio, ServicioOrdenes servicioOrdenes,
            DocumentosTemporales temporales, ServicioBitacora servicioBitacora) {
        this.servicio = servicio;
        this.servicioOrdenes = servicioOrdenes;
        this.temporales = temporales;
        this.servicioBitacora = servicioBitacora;
    }

    @Override
    public void start(Stage stage) throws IOException {
        ventana = stage;
        mostrarInicio("");
        stage.setOnHidden(evento -> detener());
        stage.show();
    }

    private void mostrarInicio(String mensaje) throws IOException {
        versionVista++;
        desafio = null;
        expiracion.stop();
        FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLInicioSesion.fxml"));
        Parent vista = cargador.load();
        login = cargador.getController();
        login.configurar(this);
        login.mostrarEstado(mensaje);
        mfa = null;
        menu = null;
        if (registro != null) { registro.limpiar(); registro = null; }
        limpiarConsultas();
        mostrar(vista, "Iniciar sesión", 480, 500);
    }

    private void mostrar(Parent vista, String titulo, int alto, int minimo) {
        mostrar(vista, titulo, 480, alto, minimo);
    }

    private void mostrar(Parent vista, String titulo, int ancho, int alto, int minimo) {
        ventana.setTitle("SecureVault - " + titulo);
        ventana.setMinWidth(ancho == 480 ? 400 : 620);
        ventana.setMinHeight(minimo);
        ventana.setScene(new Scene(vista, ancho, alto));
        ventana.sizeToScene();
    }

    public void iniciar(String usuario, SecretoTemporal contrasena) {
        FXMLInicioSesionController actual = login;
        long version = versionVista;
        ejecutar(() -> {
            try (SecretoTemporal secreto = contrasena) {
                if (cerrada || version != versionVista) { return null; }
                return servicio.iniciar(usuario, secreto);
            }
        }, referencia -> {
            try {
                FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLVerificacionMFA.fxml"));
                Parent vista = cargador.load();
                actual.limpiarContrasena();
                versionVista++;
                desafio = referencia;
                mfa = cargador.getController();
                mfa.configurar(this);
                mfa.mostrarEstado("Se envió un código al correo registrado.");
                login = null;
                mostrar(vista, "Verificar código", 600, 640);
            } catch (IOException ex) { actual.mostrarEstado("No se pudo abrir la verificación. Intenta nuevamente."); }
        }, ex -> actual.mostrarEstado(mensaje(ex)), referencia -> { });
    }

    public void verificar(SecretoTemporal codigo) {
        FXMLVerificacionMFAController actual = mfa;
        String referencia = desafio;
        long version = versionVista;
        ejecutar(() -> {
            try (SecretoTemporal secreto = codigo) {
                if (cerrada || version != versionVista) { return null; }
                return servicio.verificar(referencia, secreto);
            }
        }, acceso -> {
            if (!acceso.estaVigente()) {
                descartarSesion(acceso);
                volverAlInicio("La sesión expiró. Inicia sesión nuevamente.");
                return;
            }
            try {
                sesion = acceso;
                desafio = null;
                actual.limpiarCodigo();
                mostrarMenu("");
                expiracion.setDuration(Duration.millis(Math.max(1, sesion.getExpiracion() - System.currentTimeMillis())));
                expiracion.setOnFinished(evento -> {
                    limpiarSesion();
                    volverAlInicio("La sesión expiró. Inicia sesión nuevamente.");
                });
                expiracion.playFromStart();
            } catch (IOException ex) {
                sesion = null;
                descartarSesion(acceso);
                actual.mostrarEstado("No se pudo abrir el menú. Inicia sesión nuevamente.");
            }
        }, ex -> {
            if (ex instanceof ErrorSesionException) {
                int estado = ((ErrorSesionException) ex).getEstado();
                if (estado == 401 || estado == 409 || estado == 410 || estado == 423) {
                    volverAlInicio(mensaje(ex));
                    return;
                }
            }
            actual.mostrarEstado(mensaje(ex));
        }, this::descartarSesion);
    }

    public void cancelarMfa() {
        if (mfa != null) { mfa.limpiarCodigo(); }
        volverAlInicio("");
    }

    public void cargarLlaves() {
        if (sesion == null || !sesion.estaVigente() || "AUDITOR".equals(sesion.getRol())) { return; }
        FXMLMenuPrincipalController actual = menu;
        ejecutar(servicio::cargarLlaves, cargadas -> {
            if (llaves != null) { llaves.close(); }
            llaves = cargadas;
            actual.habilitarRegistro("OPERADOR".equals(sesion.getRol()));
            actual.mostrarEstado("Llaves cargadas.");
        }, ex -> actual.mostrarEstado("No se pudieron cargar las llaves. Revisa su configuración y formato."),
                LlavesLocales::close);
    }

    public void cerrarSesion() {
        if (sesion == null) { return; }
        String token = sesion.getToken();
        limpiarSesion();
        volverAlInicio("Cerrando sesión...");
        FXMLInicioSesionController actual = login;
        ejecutar(() -> { servicio.cerrar(token); return Boolean.TRUE; }, resultado -> actual.mostrarEstado("Sesión cerrada."),
                ex -> actual.mostrarEstado("Se cerró la sesión local. No se pudo confirmar el cierre con el servidor."),
                resultado -> { });
    }

    private void mostrarMenu(String mensaje) throws IOException {
        FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLMenuPrincipal.fxml"));
        Parent vista = cargador.load();
        versionVista++;
        if (registro != null) { registro.limpiar(); registro = null; }
        menu = cargador.getController();
        menu.configurar(this, sesion);
        menu.habilitarRegistro(llaves != null && "OPERADOR".equals(sesion.getRol()));
        menu.mostrarEstado(mensaje.isEmpty() && llaves == null && "OPERADOR".equals(sesion.getRol())
                ? "Carga tus llaves para registrar una orden." : mensaje);
        mfa = null;
        limpiarConsultas();
        mostrar(vista, "Menú principal", 460, 500);
    }

    private boolean puedeRegistrar() {
        return sesion != null && sesion.estaVigente() && "OPERADOR".equals(sesion.getRol()) && llaves != null;
    }

    public void abrirRegistro() {
        if (!puedeRegistrar()) { return; }
        try {
            FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLRegistrarOrden.fxml"));
            Parent vista = cargador.load();
            versionVista++;
            registro = cargador.getController();
            registro.configurar(this);
            mostrar(vista, "Registrar orden", 720, 700, 560);
        } catch (IOException ex) { menu.mostrarEstado("No se pudo abrir el registro de órdenes."); }
    }

    public void leerDocumentos(List<Path> rutas) {
        if (registro == null || !puedeRegistrar()) { return; }
        FXMLRegistrarOrdenController actual = registro;
        long version = versionVista;
        ejecutar(() -> {
            List<DocumentoAdjunto> nuevos = new ArrayList<>();
            for (Path ruta : rutas) {
                if (cerrada || version != versionVista) { return null; }
                nuevos.add(DocumentoAdjunto.cargar(ruta));
            }
            return nuevos;
        }, actual::incorporarDocumentos, ex -> actual.mostrarEstado(ex instanceof IllegalArgumentException
                ? ex.getMessage() : "No se pudieron leer los documentos seleccionados."), nuevos -> { });
    }

    public void registrarOrden(OrdenRegistro orden) {
        if (registro == null || !puedeRegistrar()) { return; }
        FXMLRegistrarOrdenController actual = registro;
        String token = sesion.getToken();
        String usuario = sesion.getUsername();
        PrivateKey privada = llaves.getPrivada();
        long version = versionVista;
        ejecutar(() -> {
            if (cerrada || version != versionVista) { return null; }
            return servicioOrdenes.registrar(token, usuario, orden, privada);
        }, id -> {
            try { mostrarMenu("Orden " + id + " registrada correctamente."); }
            catch (IOException ex) { actual.mostrarEstado("La orden " + id + " se registró, pero no se pudo abrir el menú."); }
        }, ex -> {
            if (ex instanceof ErrorOrdenException && ((ErrorOrdenException) ex).getEstado() == 401) {
                limpiarSesion();
                volverAlInicio(ex.getMessage());
            } else if (ex instanceof ErrorProxyException && ((ErrorProxyException) ex).getCodigo() == 413) {
                actual.mostrarEstado("La orden supera el tamaño total permitido. Reduce los documentos adjuntos.");
            } else if (ex instanceof ErrorOrdenException) {
                actual.mostrarEstado(ex.getMessage());
            } else if (ex instanceof ErrorProxyException && ((ErrorProxyException) ex).getCodigo() == 429) {
                actual.mostrarEstado(mensaje(ex));
            } else {
                actual.mostrarEstado("No se pudo confirmar el registro. Verifica si se guardó antes de enviarlo nuevamente.");
            }
        }, id -> { });
    }

    public void cancelarRegistro() {
        if (sesion == null || !sesion.estaVigente()) {
            limpiarSesion();
            volverAlInicio("La sesión expiró. Inicia sesión nuevamente.");
            return;
        }
        try { mostrarMenu(""); }
        catch (IOException ex) { registro.mostrarEstado("No se pudo abrir el menú."); }
    }

    private boolean puedeConsultar() {
        return sesion != null && sesion.estaVigente()
                && ("OPERADOR".equals(sesion.getRol()) || "AUTORIZADOR".equals(sesion.getRol()));
    }

    public void abrirConsulta() {
        if (!puedeConsultar()) { return; }
        try { mostrarConsulta(); actualizarOrdenes(); }
        catch (IOException ex) { menu.mostrarEstado("No se pudo abrir la consulta de órdenes."); }
    }

    private void mostrarConsulta() throws IOException {
        FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLConsultarOrdenes.fxml"));
        Parent vista = cargador.load();
        versionVista++;
        limpiarResolucion();
        ordenAbierta = null;
        firmaSolicitanteInvalida = false;
        if (detalle != null) { detalle.limpiar(); detalle = null; }
        consulta = cargador.getController();
        consulta.configurar(this, sesion.getRol(), ultimasOrdenes);
        mostrar(vista, "Consultar órdenes", 900, 560, 480);
    }

    public void actualizarOrdenes() {
        actualizarOrdenes("");
    }

    private void actualizarOrdenes(String mensaje) {
        if (!puedeConsultar() || consulta == null) { return; }
        FXMLConsultarOrdenesController actual = consulta;
        actual.establecerOcupado("Consultando órdenes...");
        String token = sesion.getToken();
        long version = versionVista;
        ejecutar(() -> cerrada || version != versionVista ? null : servicioOrdenes.consultar(token), lista -> {
            ultimasOrdenes = lista;
            actual.mostrarOrdenes(lista);
            if (!mensaje.isEmpty()) { actual.mostrarEstado(mensaje); }
        }, ex -> errorConsulta(ex, texto -> actual.mostrarEstado(mensaje.isEmpty() ? texto : mensaje + " " + texto)), lista -> { });
    }

    public void abrirDetalle(OrdenResumen orden) {
        if (!puedeConsultar() || consulta == null || orden == null) { return; }
        FXMLConsultarOrdenesController actual = consulta;
        actual.establecerOcupado("Consultando detalle...");
        String token = sesion.getToken();
        long version = versionVista;
        ejecutar(() -> cerrada || version != versionVista ? null : servicioOrdenes.obtenerDetalle(token, orden.getId()), datos -> {
            try {
                actual.mostrarEstado("");
                firmaSolicitanteInvalida = false;
                mostrarDetalle(datos, "");
            } catch (IOException ex) { actual.mostrarEstado("No se pudo abrir el detalle de la orden."); }
        }, ex -> errorConsulta(ex, actual::mostrarEstado), datos -> { });
    }

    private void mostrarDetalle(OrdenDetalle datos, String mensaje) throws IOException {
        FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLDetalleOrden.fxml"));
        Parent vista = cargador.load();
        versionVista++;
        limpiarResolucion();
        ordenAbierta = datos;
        detalle = cargador.getController();
        detalle.configurar(this, datos);
        detalle.configurarResolucion(sesion, llaves != null);
        if (firmaSolicitanteInvalida) { detalle.marcarFirmaInvalida(); }
        if (!mensaje.isEmpty()) { detalle.mostrarEstado(mensaje); }
        mostrar(vista, "Detalle de orden", 760, 740, 700);
    }

    private boolean puedeResolver() {
        return puedeConsultar() && "AUTORIZADOR".equals(sesion.getRol()) && llaves != null
                && ordenAbierta != null && "PENDIENTE".equals(ordenAbierta.getResumen().getEstado())
                && !sesion.getUsername().equals(ordenAbierta.getResumen().getSolicitante());
    }

    public void solicitarCodigoResolucion(Decision decision) {
        if (decision == null || !puedeResolver() || detalle == null
                || (firmaSolicitanteInvalida && decision == Decision.AUTORIZAR)) { return; }
        FXMLDetalleOrdenController actual = detalle;
        actual.establecerOcupado("Solicitando código de confirmación...");
        String token = sesion.getToken();
        int id = ordenAbierta.getResumen().getId();
        long version = versionVista;
        ejecutar(() -> {
            if (cerrada || version != versionVista) { return null; }
            servicioOrdenes.solicitarCodigo(token, id, decision);
            return Boolean.TRUE;
        }, resultado -> {
            try {
                FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLVerificacionMFA.fxml"));
                Parent vista = cargador.load();
                versionVista++;
                decisionResolucion = decision;
                mfa = cargador.getController();
                mfa.configurar(this::resolverConMfa, this::cancelarResolucionMfa,
                        (decision == Decision.AUTORIZAR ? "Autorizar" : "Rechazar") + " orden " + id, false);
                mfa.mostrarEstado("Se envió un código al correo registrado. Confirma la decisión con el teclado virtual.");
                mostrar(vista, "Confirmar resolución", 600, 640);
            } catch (IOException ex) { actual.mostrarEstado("No se pudo abrir la confirmación. Solicita un código nuevamente."); }
        }, ex -> errorResolucion(ex, false), resultado -> { });
    }

    private void resolverConMfa(SecretoTemporal codigo) {
        if (!puedeResolver() || decisionResolucion == null || mfa == null) { codigo.close(); return; }
        FXMLVerificacionMFAController actual = mfa;
        String token = sesion.getToken();
        String usuario = sesion.getUsername();
        int id = ordenAbierta.getResumen().getId();
        Decision decision = decisionResolucion;
        PrivateKey privada = llaves.getPrivada();
        long version = versionVista;
        ejecutar(() -> {
            try (SecretoTemporal secreto = codigo) {
                if (cerrada || version != versionVista) { return null; }
                return servicioOrdenes.resolver(token, usuario, id, decision, secreto, privada);
            }
        }, estado -> {
            actual.limpiarCodigo();
            volverAListaResolucion("Orden " + id + ": " + estado + ".");
        }, ex -> errorResolucion(ex, true), estado -> { });
    }

    private void errorResolucion(Exception ex, boolean enviada) {
        if (ex instanceof ErrorOrdenException) {
            ErrorOrdenException error = (ErrorOrdenException) ex;
            if (error.getEstado() == 401) {
                limpiarSesion(); volverAlInicio(error.getMessage()); return;
            }
            if ("ORDEN_YA_RESUELTA".equals(error.getCodigo())) {
                volverAListaResolucion(error.getMessage()); return;
            }
            if ("FIRMA_SOLICITANTE_INVALIDA".equals(error.getCodigo())) { firmaSolicitanteInvalida = true; }
            if (enviada && error.getEstado() == 422) {
                mfa.limpiarCodigo(); mfa.mostrarEstado(error.getMessage()); return;
            }
            if (error.getEstado() < 500) { regresarAlDetalle(error.getMessage()); return; }
        }
        if (enviada) {
            volverAListaResolucion("No se pudo confirmar la resolución. Revisa el estado de la orden antes de intentarlo nuevamente.");
        } else {
            detalle.mostrarEstado(ex instanceof ErrorOrdenException ? ex.getMessage() : mensaje(ex));
        }
    }

    private void cancelarResolucionMfa() { regresarAlDetalle(""); }

    private void regresarAlDetalle(String mensaje) {
        try { mostrarDetalle(ordenAbierta, mensaje); }
        catch (IOException ex) {
            if (mfa != null) { mfa.mostrarEstado("No se pudo abrir el detalle. Intenta cancelar nuevamente."); }
            else if (detalle != null) { detalle.mostrarEstado("No se pudo abrir el detalle."); }
        }
    }

    private void volverAListaResolucion(String mensaje) {
        try { mostrarConsulta(); actualizarOrdenes(mensaje); }
        catch (IOException ex) {
            if (mfa != null) { mfa.mostrarEstado(mensaje + " No se pudo abrir la lista. Cancela para regresar al detalle."); }
            else if (detalle != null) { detalle.mostrarEstado(mensaje); }
        }
    }

    private void limpiarResolucion() {
        if (mfa != null) { mfa.limpiarCodigo(); mfa = null; }
        decisionResolucion = null;
    }

    public void abrirDocumento(DocumentoResumen documento) {
        if (!puedeConsultar() || detalle == null || documento == null) { return; }
        FXMLDetalleOrdenController actual = detalle;
        actual.establecerOcupado("Descargando documento...");
        String token = sesion.getToken();
        long version = versionVista;
        ejecutar(() -> {
            if (cerrada || version != versionVista) { return null; }
            DocumentoDescargado descargado = servicioOrdenes.obtenerDocumento(token, documento);
            if (cerrada || version != versionVista) { return null; }
            temporales.abrir(descargado);
            return Boolean.TRUE;
        }, resultado -> actual.mostrarEstado("Documento abierto en el visor del equipo."), ex -> {
            if (ex instanceof ErrorOrdenException || ex instanceof ErrorProxyException) { errorConsulta(ex, actual::mostrarEstado); }
            else { actual.mostrarEstado("No se pudo descargar o abrir el documento. Revisa la conexión y el visor disponible."); }
        }, resultado -> { });
    }

    public void volverConsulta() {
        if (!puedeConsultar()) { limpiarSesion(); volverAlInicio("La sesión expiró. Inicia sesión nuevamente."); return; }
        try { mostrarConsulta(); }
        catch (IOException ex) { detalle.mostrarEstado("No se pudo abrir la lista."); }
    }

    public void volverMenu() {
        if (sesion == null || !sesion.estaVigente()) {
            limpiarSesion(); volverAlInicio("La sesión expiró. Inicia sesión nuevamente."); return;
        }
        try { mostrarMenu(""); }
        catch (IOException ex) {
            if (bitacora != null) { bitacora.mostrarEstado("No se pudo abrir el menú."); }
            else if (consulta != null) { consulta.mostrarEstado("No se pudo abrir el menú."); }
        }
    }

    private boolean puedeConsultarBitacora() {
        return sesion != null && sesion.estaVigente() && "AUDITOR".equals(sesion.getRol());
    }

    public void abrirBitacora() {
        if (!puedeConsultarBitacora() || bitacora != null) { return; }
        try {
            FXMLLoader cargador = new FXMLLoader(getClass().getResource("vista/FXMLBitacora.fxml"));
            Parent vista = cargador.load();
            versionVista++;
            bitacora = cargador.getController();
            bitacora.configurar(this);
            mostrar(vista, "Bitácora de seguridad", 1040, 700, 600);
            actualizarBitacora();
        } catch (IOException ex) { menu.mostrarEstado("No se pudo abrir la bitácora de seguridad."); }
    }

    public void actualizarBitacora() {
        if (!puedeConsultarBitacora() || bitacora == null) { return; }
        FXMLBitacoraController actual = bitacora;
        actual.establecerOcupado("Consultando bitácora...");
        String token = sesion.getToken();
        long version = versionVista;
        ejecutar(() -> cerrada || version != versionVista ? null : servicioBitacora.consultar(token), actual::mostrarRegistros,
                ex -> errorBitacora(ex, actual), registros -> { });
    }

    public void validarBitacora() {
        if (!puedeConsultarBitacora() || bitacora == null) { return; }
        FXMLBitacoraController actual = bitacora;
        actual.establecerOcupado("Validando integridad de la bitácora...");
        String token = sesion.getToken();
        long version = versionVista;
        ejecutar(() -> cerrada || version != versionVista ? null : servicioBitacora.validar(token), actual::mostrarAuditoria,
                ex -> errorBitacora(ex, actual), resultados -> { });
    }

    private void errorBitacora(Exception ex, FXMLBitacoraController actual) {
        if (ex instanceof ErrorBitacoraException) {
            if (((ErrorBitacoraException) ex).getEstado() == 401) {
                limpiarSesion(); volverAlInicio(ex.getMessage()); return;
            }
            actual.mostrarEstado(ex.getMessage());
        } else { actual.mostrarEstado(mensaje(ex)); }
    }

    private void errorConsulta(Exception ex, Consumer<String> mostrarError) {
        if (ex instanceof ErrorOrdenException && ((ErrorOrdenException) ex).getEstado() == 401) {
            limpiarSesion(); volverAlInicio(ex.getMessage());
        } else if (ex instanceof ErrorOrdenException || ex instanceof ErrorProxyException) {
            mostrarError.accept(ex instanceof ErrorOrdenException ? ex.getMessage() : mensaje(ex));
        } else { mostrarError.accept("No se pudo completar la consulta. Revisa la conexión e intenta nuevamente."); }
    }

    private void limpiarConsultas() {
        if (bitacora != null) { bitacora.limpiar(); bitacora = null; }
        limpiarResolucion();
        ordenAbierta = null;
        firmaSolicitanteInvalida = false;
        if (consulta != null) { consulta.limpiar(); consulta = null; }
        if (detalle != null) { detalle.limpiar(); detalle = null; }
        ultimasOrdenes = Collections.emptyList();
    }

    private void limpiarSesion() {
        expiracion.stop();
        if (llaves != null) { llaves.close(); llaves = null; }
        if (sesion != null) { sesion.close(); sesion = null; }
        if (registro != null) { registro.limpiar(); }
        limpiarConsultas();
        tareas.execute(() -> {
            try { temporales.close(); }
            catch (IOException ex) { System.err.println("No se pudieron eliminar todos los respaldos temporales."); }
        });
    }

    private void volverAlInicio(String mensaje) {
        try { mostrarInicio(mensaje); }
        catch (IOException ex) { new Alert(Alert.AlertType.ERROR, "No se pudo abrir el inicio de sesión.").show(); }
    }

    private <T> void ejecutar(Callable<T> operacion, Consumer<T> exito,
            Consumer<Exception> fallo, Consumer<T> descartar) {
        long version = versionVista;
        Task<T> tarea = new Task<T>() {
            @Override
            protected T call() throws Exception {
                T resultado = operacion.call();
                if (resultado != null && (cerrada || version != versionVista)) {
                    descartar.accept(resultado);
                    return null;
                }
                return resultado;
            }
        };
        tarea.setOnSucceeded(evento -> {
            T resultado = tarea.getValue();
            if (resultado == null) { return; }
            if (cerrada || version != versionVista) { descartar.accept(resultado); }
            else { exito.accept(resultado); }
        });
        tarea.setOnFailed(evento -> {
            if (!cerrada && version == versionVista) {
                Throwable error = tarea.getException();
                fallo.accept(error instanceof Exception ? (Exception) error : new IOException("Fallo de servicio."));
            }
        });
        tareas.execute(tarea);
    }

    private void descartarSesion(Sesion acceso) {
        String token = acceso.getToken();
        acceso.close();
        revocarEnSegundoPlano(token);
    }

    private void revocarEnSegundoPlano(String token) {
        if (token == null) { return; }
        Runnable revocar = () -> {
            try { servicio.cerrar(token); }
            catch (Exception ex) { System.err.println("No se pudo confirmar la revocación de la sesión."); }
        };
        if (cerrada && !javafx.application.Platform.isFxApplicationThread()) { revocar.run(); return; }
        try { tareas.execute(revocar); }
        catch (RejectedExecutionException ex) { System.err.println("La sesión quedará sujeta a su expiración."); }
    }

    private static String mensaje(Exception error) {
        if (error instanceof ErrorSesionException) { return error.getMessage(); }
        if (error instanceof ErrorProxyException) {
            int codigo = ((ErrorProxyException) error).getCodigo();
            if (codigo == 429) { return "Demasiadas solicitudes. Espera un momento e intenta nuevamente."; }
            if (codigo == 413) { return "La solicitud supera el tamaño permitido."; }
        }
        return "No se pudo completar la operación. Revisa la conexión y la configuración local.";
    }

    private void detener() {
        if (cerrada) { return; }
        cerrada = true;
        versionVista++;
        desafio = null;
        if (login != null) { login.limpiarContrasena(); }
        if (mfa != null) { mfa.limpiarCodigo(); }
        String token = sesion == null ? null : sesion.getToken();
        limpiarSesion();
        revocarEnSegundoPlano(token);
        tareas.shutdown();
    }

    @Override
    public void stop() { detener(); }

    public static void main(String[] args) {
        launch(args);
    }
}
