package securevault.cliente.controlador;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Comparator;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import javafx.application.Platform;
import javafx.embed.swing.JFXPanel;
import javafx.event.Event;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.TextArea;
import javafx.scene.control.TableView;
import securevault.cliente.modelo.pojo.OrdenRegistro;
import securevault.cliente.modelo.pojo.Decision;
import securevault.cliente.modelo.pojo.OrdenResumen;
import securevault.cliente.modelo.pojo.OrdenDetalle;
import securevault.cliente.modelo.pojo.DocumentoResumen;
import securevault.cliente.modelo.pojo.DocumentoDescargado;
import securevault.cliente.utilidades.DocumentosTemporales;
import java.util.List;
import securevault.cliente.modelo.servicio.ServicioOrdenes;
import securevault.cliente.modelo.servicio.ErrorOrdenException;
import java.security.PrivateKey;
import java.util.Collections;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.stage.Stage;
import securevault.cliente.SecureVaultCliente;
import securevault.cliente.configuracion.Configuracion;
import securevault.cliente.modelo.pojo.Sesion;
import securevault.cliente.modelo.pojo.RegistroBitacora;
import securevault.cliente.modelo.pojo.ResultadoAuditoria;
import securevault.cliente.modelo.servicio.ServicioBitacora;
import securevault.cliente.modelo.servicio.ErrorBitacoraException;
import securevault.cliente.modelo.servicio.ErrorSesionException;
import securevault.cliente.modelo.servicio.ServicioSesion;
import securevault.cliente.protocolo.DatosSesion;
import securevault.cliente.seguridad.LlavesLocales;
import securevault.cliente.seguridad.SecretoTemporal;

public final class InterfazSesionTest {

    private static int pruebas;

    private InterfazSesionTest() { }

    public static void main(String[] args) throws Exception {
        new JFXPanel();
        Platform.setImplicitExit(false);
        try {
            probarCancelacionYRespuestaTardia();
            probarMenuLlavesYCierreSinConexion();
            probarErroresMfa();
            probarAuditorYExpiracion();
            probarCerrarVentanaConSesion();
            probarCerrarVentanaDuranteMfa();
            probarRegistroDeOrden();
            probarRegistroSinPermiso();
            probarRegistroConSesionInvalida();
            probarConsultaDetalleYDocumento();
            probarConsultaTardiaY401();
            probarResolucionConMfa();
            probarErroresResolucion();
            probarResolucionSinConfirmacion();
            probarConsultaBitacora();
            probarBitacoraTardiaY401();
            probarBitacoraSinPermiso();
            probarAuditoriaBitacora();
            probarAuditoriaTardiaY401();
            System.out.println("Pruebas de interfaz de sesion superadas: " + pruebas + ".");
        } finally { Platform.exit(); }
    }

    private static void probarCancelacionYRespuestaTardia() throws Exception {
        try (Entorno e = new Entorno()) {
            e.servicio.inicio = new CountDownLatch(1);
            e.capturarLogin();
            esperar(() -> e.servicio.inicios.get() == 1);
            fx(() -> {
                e.pulsar("btnContinuar");
                comprobar(e.nodo("btnContinuar").isDisabled(), "No se bloqueo el envio duplicado.");
                comprobar(e.texto("lbMascaraContrasena").isEmpty(), "Se conservo la captura visible de contrasena.");
                return null;
            });
            comprobar(e.servicio.inicios.get() == 1, "Se enviaron credenciales duplicadas.");
            e.servicio.inicio.countDown();
            esperar(() -> fx(() -> e.existe("btnConfirmar")));
            comprobarBorrado(e.servicio.captura);
            fx(() -> {
                e.pulsar("btn0"); e.pulsar("btn1"); e.pulsar("btnConfirmar");
                comprobar(e.texto("lbEstado").contains("seis"), "Se acepto un codigo incompleto.");
                return null;
            });
            e.servicio.verificacion = new CountDownLatch(1);
            fx(() -> {
                for (String digito : new String[] {"2", "3", "4", "5"}) { e.pulsar("btn" + digito); }
                e.pulsar("btnConfirmar"); e.pulsar("btnConfirmar");
                return null;
            });
            esperar(() -> e.servicio.verificaciones.get() == 1);
            fx(() -> { e.pulsar("btnCancelar"); return null; });
            comprobar(fx(() -> e.existe("tfUsuario")), "Cancelar no regreso al login.");
            e.servicio.verificacion.countDown();
            esperar(() -> e.servicio.cierres.get() == 1);
            comprobar(fx(() -> !e.existe("btnCerrarSesion")), "Una respuesta tardia abrio una sesion.");
            comprobar(e.servicio.ultimaSesion.getToken() == null, "No se descarto la sesion tardia.");
            comprobarBorrado(e.servicio.captura);
        }
    }

    private static void probarMenuLlavesYCierreSinConexion() throws Exception {
        try (Entorno e = new Entorno()) {
            e.acceder();
            comprobar(fx(() -> e.texto("lbUsuario").equals("operador01") && e.texto("lbRol").equals("OPERADOR")),
                    "El menu no muestra la identidad del servidor.");
            Path archivoPrivado = e.temporal.resolve("privada.key");
            byte[] privada = Files.readAllBytes(archivoPrivado);
            Files.write(archivoPrivado, new byte[] {1, 2, 3});
            fx(() -> { e.pulsar("btnCargarLlaves"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("No se pudieron cargar")));
            comprobar(fx(() -> !e.nodo("btnCargarLlaves").isDisabled()), "La llave invalida impidio reintentar.");
            Files.write(archivoPrivado, privada);
            Arrays.fill(privada, (byte) 0);
            fx(() -> { e.pulsar("btnCargarLlaves"); e.pulsar("btnCargarLlaves"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").equals("Llaves cargadas.")));
            comprobar(e.servicio.cargas.get() == 2, "Se duplico la carga de llaves.");
            e.servicio.fallarCierre = true;
            fx(() -> { e.pulsar("btnCerrarSesion"); return null; });
            esperar(() -> fx(() -> e.existe("tfUsuario") && e.texto("lbEstado").contains("No se pudo confirmar")));
            comprobar(e.servicio.ultimaSesion.getToken() == null, "La salida sin conexion conservo el token.");
            try { e.servicio.ultimasLlaves.getPrivada(); throw new AssertionError("Se conservaron las llaves."); }
            catch (IllegalStateException ex) { pruebas++; }
            comprobar(e.servicio.tokenCerrado != null, "No se intento revocar el token anterior.");
        }
    }

    private static void probarErroresMfa() throws Exception {
        try (Entorno e = new Entorno()) {
            e.capturarLogin();
            esperar(() -> fx(() -> e.existe("btnConfirmar")));
            e.servicio.estadoMfa = 422;
            e.capturarMfa();
            esperar(() -> fx(() -> e.texto("lbEstado").contains("incorrecto")));
            comprobar(fx(() -> e.existe("btnConfirmar") && !e.nodo("btnConfirmar").isDisabled()
                    && e.texto("lbCaptura").isEmpty()), "El error no permitio recapturar el codigo.");
            e.servicio.estadoMfa = 410;
            e.capturarMfa();
            esperar(() -> fx(() -> e.existe("tfUsuario") && e.texto("lbEstado").contains("expiró")));
            comprobar(e.servicio.ultimaSesion == null, "Un codigo vencido creo sesion.");
        }
    }

    private static void probarAuditorYExpiracion() throws Exception {
        try (Entorno e = new Entorno()) {
            e.servicio.rol = "AUDITOR";
            e.servicio.vigencia = 1500;
            e.acceder();
            comprobar(fx(() -> !e.nodo("btnCargarLlaves").isVisible() && !e.nodo("btnCargarLlaves").isManaged()),
                    "El auditor tiene opciones de llaves de firma.");
            esperar(() -> fx(() -> e.existe("tfUsuario") && e.texto("lbEstado").contains("sesión expiró")));
            comprobar(e.servicio.ultimaSesion.getToken() == null, "La expiracion conservo la sesion local.");
        }
    }

    private static void probarCerrarVentanaConSesion() throws Exception {
        try (Entorno e = new Entorno()) {
            e.acceder();
            fx(() -> { e.ventana.close(); return null; });
            esperar(() -> e.servicio.cierres.get() == 1);
            comprobar(e.servicio.ultimaSesion.getToken() == null, "Cerrar la ventana conservo la sesion.");
        }
    }

    private static void probarCerrarVentanaDuranteMfa() throws Exception {
        try (Entorno e = new Entorno()) {
            e.capturarLogin();
            esperar(() -> fx(() -> e.existe("btnConfirmar")));
            e.servicio.verificacion = new CountDownLatch(1);
            e.capturarMfa();
            esperar(() -> e.servicio.verificaciones.get() == 1);
            fx(() -> { e.ventana.close(); return null; });
            e.servicio.verificacion.countDown();
            esperar(() -> e.servicio.cierres.get() == 1);
            comprobar(e.servicio.ultimaSesion.getToken() == null, "El cierre durante MFA conservo el acceso tardio.");
            comprobarBorrado(e.servicio.captura);
        }
    }

    private static <T> T fx(Callable<T> accion) throws Exception {
        FutureTask<T> tarea = new FutureTask<>(accion);
        Platform.runLater(tarea);
        return tarea.get(5, TimeUnit.SECONDS);
    }

    private static void probarRegistroDeOrden() throws Exception {
        try (Entorno e = new Entorno()) {
            e.acceder();
            comprobar(fx(() -> e.nodo("btnNuevaOrden").isDisabled()), "Se habilito el registro sin llaves.");
            e.abrirRegistro();
            fx(() -> { e.pulsar("btnRevisar"); return null; });
            comprobar(fx(() -> !e.texto("lbEstado").isEmpty() && !e.nodo("vbConfirmacion").isVisible()),
                    "El formulario vacio paso a confirmacion.");
            e.prepararOrden();
            fx(() -> {
                e.pulsar("btnRevisar");
                comprobar(e.nodo("vbConfirmacion").isVisible(), "No se mostro la confirmacion.");
                comprobar(((TextArea) e.nodo("taResumen")).getText().contains("12.50"), "No se reviso el monto canonico.");
                e.pulsar("btnEditar");
                comprobar(((TextField) e.nodo("tfBeneficiario")).getText().equals("Empresa | Norte"), "Editar perdio los datos.");
                e.pulsar("btnRevisar");
                return null;
            });
            e.ordenes.estado = 400;
            e.ordenes.espera = new CountDownLatch(1);
            fx(() -> { e.pulsar("btnEnviar"); e.pulsar("btnEnviar"); return null; });
            esperar(() -> e.ordenes.envios.get() == 1);
            comprobar(fx(() -> e.nodo("btnEnviar").isDisabled()), "No se bloqueo el envio duplicado de orden.");
            e.ordenes.espera.countDown();
            esperar(() -> fx(() -> e.texto("lbEstado").contains("firma")));
            comprobar(fx(() -> ((TableView<?>) e.nodo("tvDocumentos")).getItems().size() == 1
                    && !e.nodo("btnEditar").isDisabled()), "El rechazo elimino la captura.");
            comprobar(e.ordenes.envios.get() == 1 && e.ordenes.ultima.getMonto().equals("12.50"),
                    "Se duplico o altero el envio.");
            e.ordenes.estado = 200;
            fx(() -> { e.pulsar("btnEnviar"); return null; });
            esperar(() -> fx(() -> e.existe("btnNuevaOrden") && e.texto("lbEstado").contains("42")));
            comprobar(fx(() -> !e.nodo("btnNuevaOrden").isDisabled()), "El registro correcto descarto las llaves.");
            fx(() -> { e.pulsar("btnNuevaOrden"); e.pulsar("btnCancelar"); return null; });
            comprobar(fx(() -> e.existe("btnNuevaOrden")), "Cancelar no regreso al menu.");
        }
    }

    private static void probarRegistroSinPermiso() throws Exception {
        try (Entorno e = new Entorno()) {
            e.servicio.rol = "AUTORIZADOR";
            e.acceder();
            fx(() -> { e.aplicacion.abrirRegistro(); return null; });
            comprobar(fx(() -> !e.nodo("btnNuevaOrden").isVisible() && !e.existe("tfMonto")),
                    "El autorizador accedio al formulario del operador.");
        }
    }

    private static void probarRegistroConSesionInvalida() throws Exception {
        try (Entorno e = new Entorno()) {
            e.acceder(); e.abrirRegistro(); e.prepararOrden();
            e.ordenes.estado = 401;
            fx(() -> { e.pulsar("btnRevisar"); e.pulsar("btnEnviar"); return null; });
            esperar(() -> fx(() -> e.existe("tfUsuario")));
            comprobar(e.servicio.ultimaSesion.getToken() == null, "El error 401 conservo la sesion.");
            try { e.servicio.ultimasLlaves.getPrivada(); throw new AssertionError("El error 401 conservo las llaves."); }
            catch (IllegalStateException ex) { pruebas++; }
        }
    }

    private static final class OrdenesControladas extends ServicioOrdenes {
        private final AtomicInteger envios = new AtomicInteger();
        private volatile CountDownLatch espera = new CountDownLatch(0);
        private volatile int estado = 200;
        private volatile OrdenRegistro ultima;
        private final AtomicInteger consultas = new AtomicInteger();
        private final AtomicInteger descargas = new AtomicInteger();
        private volatile CountDownLatch esperaConsulta = new CountDownLatch(0);
        private volatile boolean falloConsulta;
        private volatile int estadoConsulta = 200;
        private final AtomicInteger codigos = new AtomicInteger();
        private final AtomicInteger resoluciones = new AtomicInteger();
        private volatile CountDownLatch esperaResolucion = new CountDownLatch(0);
        private volatile int estadoResolucion = 200;
        private volatile String errorResolucion = "CODIGO_INCORRECTO";
        private volatile boolean falloResolucion;
        private volatile Decision decisionEnviada;
        private volatile char[] capturaCodigo;
        private volatile List<OrdenResumen> lista = Collections.singletonList(
                new OrdenResumen(42, "operador01", "12.50", "Empresa | Norte", "PENDIENTE", 1800000000000L));

        @Override
        public int registrar(String token, String usuario, OrdenRegistro orden, PrivateKey privada) throws Exception {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("El registro bloqueo JavaFX."); }
            if (token == null || privada == null) { throw new AssertionError("Faltan token o llave."); }
            envios.incrementAndGet();
            ultima = orden;
            if (!espera.await(10, TimeUnit.SECONDS)) { throw new IOException("Tiempo de prueba agotado."); }
            if (estado != 200) { throw new ErrorOrdenException(estado, "FIRMA_INVALIDA"); }
            return 42;
        }

        @Override
        public List<OrdenResumen> consultar(String token) throws Exception {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("La consulta bloqueo JavaFX."); }
            consultas.incrementAndGet();
            if (!esperaConsulta.await(10, TimeUnit.SECONDS)) { throw new IOException("Tiempo agotado."); }
            if (falloConsulta) { throw new IOException("Sin conexion de prueba."); }
            if (estadoConsulta != 200) { throw new ErrorOrdenException(estadoConsulta, "TOKEN_INVALIDO"); }
            return lista;
        }

        @Override
        public OrdenDetalle obtenerDetalle(String token, int id) {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("El detalle bloqueo JavaFX."); }
            return new OrdenDetalle(lista.get(0), "Compra\nmensual",
                    Collections.singletonList(new DocumentoResumen(7, "respaldo.pdf", "pdf", 8)));
        }

        @Override
        public DocumentoDescargado obtenerDocumento(String token, DocumentoResumen documento) {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("La descarga bloqueo JavaFX."); }
            descargas.incrementAndGet();
            return new DocumentoDescargado(documento, "%PDF-1.4".getBytes(StandardCharsets.US_ASCII));
        }

        @Override
        public void solicitarCodigo(String token, int id, Decision decision) throws Exception {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("La solicitud de codigo bloqueo JavaFX."); }
            codigos.incrementAndGet();
            decisionEnviada = decision;
            if (estadoResolucion != 200 && "FIRMA_SOLICITANTE_INVALIDA".equals(errorResolucion)) {
                throw new ErrorOrdenException(estadoResolucion, errorResolucion);
            }
        }

        @Override
        public String resolver(String token, String usuario, int id, Decision decision,
                SecretoTemporal codigo, PrivateKey privada) throws Exception {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("La resolucion bloqueo JavaFX."); }
            if (id != 42 || decision != decisionEnviada || privada == null || token == null) {
                throw new AssertionError("Se altero el contexto de la resolucion.");
            }
            resoluciones.incrementAndGet();
            return codigo.usarConResultado(datos -> {
                capturaCodigo = datos;
                if (!esperaResolucion.await(10, TimeUnit.SECONDS)) { throw new IOException("Tiempo agotado."); }
                if (falloResolucion) { throw new IOException("Confirmacion no disponible."); }
                if (estadoResolucion != 200) { throw new ErrorOrdenException(estadoResolucion, errorResolucion); }
                lista = Collections.emptyList();
                return decision.getEstadoResultante();
            });
        }
    }

    private static final class VisorControlado extends DocumentosTemporales {
        private volatile Path abierto;
        private volatile CountDownLatch espera = new CountDownLatch(0);
        @Override
        protected void abrirArchivo(Path archivo) throws IOException {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("El visor bloqueo JavaFX."); }
            abierto = archivo;
            try {
                if (!espera.await(10, TimeUnit.SECONDS)) { throw new IOException("Tiempo agotado."); }
            } catch (InterruptedException ex) { Thread.currentThread().interrupt(); throw new IOException(ex); }
        }
    }

    private static void probarConsultaDetalleYDocumento() throws Exception {
        try (Entorno e = new Entorno()) {
            e.acceder();
            comprobar(fx(() -> !e.nodo("btnConsultarOrdenes").isDisabled()), "La consulta requiere indebidamente llaves.");
            e.ordenes.esperaConsulta = new CountDownLatch(1);
            fx(() -> { e.pulsar("btnConsultarOrdenes"); return null; });
            esperar(() -> e.ordenes.consultas.get() == 1);
            comprobar(fx(() -> e.nodo("btnActualizar").isDisabled()), "Se permitio actualizar dos veces.");
            e.ordenes.esperaConsulta.countDown();
            esperar(() -> fx(() -> ((TableView<?>) e.nodo("tvOrdenes")).getItems().size() == 1));
            comprobar(fx(() -> e.nodo("btnDetalle").isDisabled()), "Se habilito detalle sin seleccion.");
            fx(() -> {
                ((TableView<?>) e.nodo("tvOrdenes")).getSelectionModel().select(0);
                e.pulsar("btnDetalle");
                return null;
            });
            esperar(() -> fx(() -> e.existe("tvRespaldos")));
            comprobar(fx(() -> ((TextArea) e.nodo("taDetalle")).getText().contains("Empresa | Norte")),
                    "El detalle perdio los datos consultados.");
            e.visor.espera = new CountDownLatch(1);
            fx(() -> {
                ((TableView<?>) e.nodo("tvRespaldos")).getSelectionModel().select(0);
                e.pulsar("btnAbrirDocumento"); e.pulsar("btnAbrirDocumento");
                return null;
            });
            esperar(() -> e.visor.abierto != null);
            Path archivo = e.visor.abierto;
            comprobar(e.ordenes.descargas.get() == 1 && Files.exists(archivo)
                    && archivo.getFileName().toString().endsWith(".pdf"), "No se descargo un respaldo temporal seguro.");
            e.visor.espera.countDown();
            esperar(() -> fx(() -> e.texto("lbEstado").contains("Documento abierto")));
            fx(() -> { e.pulsar("btnVolverLista"); return null; });
            comprobar(fx(() -> ((TableView<?>) e.nodo("tvOrdenes")).getItems().size() == 1)
                    && e.ordenes.consultas.get() == 1, "Volver perdio la lista o disparo una consulta inesperada.");
            e.ordenes.falloConsulta = true;
            fx(() -> { e.pulsar("btnActualizar"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("No se pudo")));
            comprobar(fx(() -> ((TableView<?>) e.nodo("tvOrdenes")).getItems().size() == 1),
                    "Una falla de conexion borro la ultima lista valida.");
            e.ordenes.falloConsulta = false;
            e.ordenes.lista = Collections.emptyList();
            fx(() -> { e.pulsar("btnActualizar"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("No hay órdenes")));
            fx(() -> { e.pulsar("btnVolverMenu"); e.pulsar("btnCerrarSesion"); return null; });
            esperar(() -> e.servicio.cierres.get() == 1);
            comprobar(!Files.exists(archivo), "Cerrar sesion no limpio el respaldo temporal.");
        }
    }

    private static void probarConsultaTardiaY401() throws Exception {
        try (Entorno e = new Entorno()) {
            e.servicio.rol = "AUTORIZADOR";
            e.acceder();
            e.ordenes.esperaConsulta = new CountDownLatch(1);
            fx(() -> { e.pulsar("btnConsultarOrdenes"); return null; });
            esperar(() -> e.ordenes.consultas.get() == 1);
            comprobar(fx(() -> e.texto("lbTitulo").equals("Órdenes pendientes")), "El autorizador no tiene su lista.");
            fx(() -> { e.pulsar("btnVolverMenu"); return null; });
            e.ordenes.esperaConsulta.countDown();
            fx(() -> { e.pulsar("btnConsultarOrdenes"); return null; });
            esperar(() -> fx(() -> e.existe("tvOrdenes") && ((TableView<?>) e.nodo("tvOrdenes")).getItems().size() == 1));
            e.ordenes.estadoConsulta = 401;
            fx(() -> { e.pulsar("btnActualizar"); return null; });
            esperar(() -> fx(() -> e.existe("tfUsuario")));
            comprobar(e.servicio.ultimaSesion.getToken() == null, "La consulta con 401 conservo la sesion.");
        }
    }

    private static void probarResolucionConMfa() throws Exception {
        try (Entorno e = new Entorno()) {
            e.abrirDetalleAutorizador();
            fx(() -> {
                e.pulsar("btnAutorizar");
                comprobar(e.nodo("vbConfirmacionResolucion").isVisible()
                        && e.texto("lbConfirmacionResolucion").contains("42"), "No se confirmo la orden seleccionada.");
                e.pulsar("btnSeguirRevisando");
                comprobar(!e.nodo("vbConfirmacionResolucion").isVisible(), "No se permitio seguir revisando.");
                e.pulsar("btnAutorizar"); e.pulsar("btnSolicitarCodigo"); e.pulsar("btnSolicitarCodigo");
                return null;
            });
            esperar(() -> fx(() -> e.existe("btnConfirmar")));
            comprobar(e.ordenes.codigos.get() == 1 && e.ordenes.resoluciones.get() == 0,
                    "Se resolvio sin MFA o se pidio codigo duplicado.");
            comprobar(fx(() -> e.texto("lbTituloCodigo").contains("Autorizar orden 42")), "MFA perdio el contexto.");
            e.ordenes.estadoResolucion = 422;
            e.capturarMfa();
            esperar(() -> fx(() -> e.texto("lbEstado").contains("incorrecto")));
            comprobarBorrado(e.ordenes.capturaCodigo);
            comprobar(fx(() -> !e.nodo("btnConfirmar").isDisabled() && e.texto("lbCaptura").isEmpty()),
                    "El codigo incorrecto no permitio recapturar.");
            e.ordenes.estadoResolucion = 200;
            e.ordenes.esperaResolucion = new CountDownLatch(1);
            e.capturarMfa();
            esperar(() -> e.ordenes.resoluciones.get() == 2);
            fx(() -> {
                comprobar(e.nodo("btnCancelar").isDisabled(), "Se permitio cancelar durante una resolucion enviada.");
                e.pulsar("btnConfirmar"); e.pulsar("btnCancelar"); return null;
            });
            comprobar(e.ordenes.resoluciones.get() == 2, "Se duplico la resolucion.");
            e.ordenes.esperaResolucion.countDown();
            esperar(() -> fx(() -> e.existe("tvOrdenes") && e.texto("lbEstado").contains("AUTORIZADA")));
            comprobar(fx(() -> ((TableView<?>) e.nodo("tvOrdenes")).getItems().isEmpty()), "No se actualizo la lista pendiente.");
            comprobarBorrado(e.ordenes.capturaCodigo);
        }
    }

    private static void probarErroresResolucion() throws Exception {
        try (Entorno e = new Entorno()) {
            e.abrirDetalleAutorizador();
            fx(() -> { e.pulsar("btnRechazar"); e.pulsar("btnSolicitarCodigo"); return null; });
            esperar(() -> fx(() -> e.existe("btnConfirmar")));
            fx(() -> { e.pulsar("btnCancelar"); return null; });
            comprobar(fx(() -> e.existe("tvRespaldos")) && e.ordenes.resoluciones.get() == 0,
                    "Cancelar resolvio la orden o perdio su detalle.");
            fx(() -> { e.pulsar("btnRechazar"); e.pulsar("btnSolicitarCodigo"); return null; });
            esperar(() -> fx(() -> e.existe("btnConfirmar")));
            e.ordenes.estadoResolucion = 410;
            e.ordenes.errorResolucion = "CODIGO_EXPIRADO";
            e.capturarMfa();
            esperar(() -> fx(() -> e.existe("tvRespaldos") && e.texto("lbEstado").contains("expiró")));
            comprobar(e.servicio.ultimaSesion.getToken() != null, "El codigo vencido cerro la sesion.");
            for (int estado : new int[] {423, 409}) {
                e.ordenes.estadoResolucion = estado;
                e.ordenes.errorResolucion = estado == 423 ? "INTENTOS_AGOTADOS" : "CODIGO_UTILIZADO";
                fx(() -> { e.pulsar("btnRechazar"); e.pulsar("btnSolicitarCodigo"); return null; });
                esperar(() -> fx(() -> e.existe("btnConfirmar")));
                e.capturarMfa();
                esperar(() -> fx(() -> e.existe("tvRespaldos")));
                comprobar(e.servicio.ultimaSesion.getToken() != null && fx(() -> e.texto("lbEstado").contains("código")),
                        "El codigo inutilizable no regreso al detalle con sesion vigente.");
            }
            e.ordenes.estadoResolucion = 400;
            e.ordenes.errorResolucion = "FIRMA_SOLICITANTE_INVALIDA";
            fx(() -> { e.pulsar("btnAutorizar"); e.pulsar("btnSolicitarCodigo"); return null; });
            esperar(() -> fx(() -> e.existe("tvRespaldos") && e.texto("lbEstado").contains("firma")));
            comprobar(fx(() -> e.nodo("btnAutorizar").isDisabled() && !e.nodo("btnRechazar").isDisabled()),
                    "La firma del solicitante invalida impidio rechazar.");
            e.ordenes.estadoResolucion = 200;
            fx(() -> { e.pulsar("btnRechazar"); e.pulsar("btnSolicitarCodigo"); return null; });
            esperar(() -> fx(() -> e.existe("btnConfirmar")));
            e.capturarMfa();
            esperar(() -> fx(() -> e.existe("tvOrdenes") && e.texto("lbEstado").contains("RECHAZADA")));
            comprobar(e.ordenes.decisionEnviada == Decision.RECHAZAR, "No se conservo la decision de rechazar.");
        }
        try (Entorno e = new Entorno()) {
            e.abrirDetalleAutorizador();
            fx(() -> { e.pulsar("btnAutorizar"); e.pulsar("btnSolicitarCodigo"); return null; });
            esperar(() -> fx(() -> e.existe("btnConfirmar")));
            e.ordenes.falloResolucion = true;
            e.capturarMfa();
            esperar(() -> fx(() -> e.existe("tvOrdenes") && e.texto("lbEstado").contains("Revisa el estado")));
            comprobar(e.ordenes.resoluciones.get() == 1, "Se reintento automaticamente una resolucion incierta.");
        }
        try (Entorno e = new Entorno()) {
            e.abrirDetalleAutorizador();
            fx(() -> { e.pulsar("btnAutorizar"); e.pulsar("btnSolicitarCodigo"); return null; });
            esperar(() -> fx(() -> e.existe("btnConfirmar")));
            e.ordenes.estadoResolucion = 401;
            e.ordenes.errorResolucion = "TOKEN_INVALIDO";
            e.capturarMfa();
            esperar(() -> fx(() -> e.existe("tfUsuario")));
            comprobar(e.servicio.ultimaSesion.getToken() == null, "Una resolucion con 401 conservo la sesion.");
        }
    }

    private static void probarResolucionSinConfirmacion() throws Exception {
        try (Entorno e = new Entorno()) {
            e.acceder();
            fx(() -> { e.pulsar("btnConsultarOrdenes"); return null; });
            esperar(() -> fx(() -> ((TableView<?>) e.nodo("tvOrdenes")).getItems().size() == 1));
            fx(() -> {
                ((TableView<?>) e.nodo("tvOrdenes")).getSelectionModel().select(0); e.pulsar("btnDetalle"); return null;
            });
            esperar(() -> fx(() -> e.existe("tvRespaldos")));
            comprobar(fx(() -> !e.nodo("hbResolucion").isVisible()), "El operador tiene controles de resolucion.");
        }
        try (Entorno e = new Entorno()) {
            e.servicio.rol = "AUTORIZADOR";
            e.acceder();
            fx(() -> { e.pulsar("btnConsultarOrdenes"); return null; });
            esperar(() -> fx(() -> ((TableView<?>) e.nodo("tvOrdenes")).getItems().size() == 1));
            fx(() -> {
                ((TableView<?>) e.nodo("tvOrdenes")).getSelectionModel().select(0); e.pulsar("btnDetalle"); return null;
            });
            esperar(() -> fx(() -> e.existe("tvRespaldos")));
            comprobar(fx(() -> e.nodo("btnAutorizar").isDisabled() && e.nodo("btnRechazar").isDisabled()),
                    "Se permitio resolver sin llaves o una orden propia.");
        }
    }

    private static void probarConsultaBitacora() throws Exception {
        try (Entorno e = new Entorno()) {
            e.servicio.rol = "AUDITOR";
            e.acceder();
            comprobar(fx(() -> e.nodo("btnBitacora").isVisible() && !e.nodo("btnBitacora").isDisabled()),
                    "El auditor no puede consultar sin cargar llaves.");
            e.bitacora.espera = new CountDownLatch(1);
            fx(() -> { e.pulsar("btnBitacora"); e.pulsar("btnActualizarBitacora"); return null; });
            esperar(() -> e.bitacora.consultas.get() == 1);
            comprobar(fx(() -> e.nodo("btnActualizarBitacora").isDisabled()), "Se duplico la consulta de bitacora.");
            e.bitacora.espera.countDown();
            esperar(() -> fx(() -> ((TableView<?>) e.nodo("tvBitacora")).getItems().size() == 1));
            fx(() -> {
                ((TableView<?>) e.nodo("tvBitacora")).getSelectionModel().select(0);
                TextArea detalle = (TextArea) e.nodo("taDetalleEvento");
                comprobar(!detalle.isEditable() && detalle.getText().contains("Sin usuario identificado")
                        && detalle.getText().contains("Detalle | completo\nSegunda línea")
                        && detalle.getText().contains("hash alterado"), "El detalle de bitacora no conserva la evidencia.");
                return null;
            });
            e.bitacora.fallar = true;
            fx(() -> { e.pulsar("btnActualizarBitacora"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("No se pudo")));
            comprobar(fx(() -> ((TableView<?>) e.nodo("tvBitacora")).getItems().size() == 1), "El fallo borro la ultima lista valida.");
            e.bitacora.fallar = false;
            e.bitacora.estado = 413;
            fx(() -> { e.pulsar("btnActualizarBitacora"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("supera el tamaño")));
            comprobar(fx(() -> ((TableView<?>) e.nodo("tvBitacora")).getItems().size() == 1), "El exceso de tamano borro la consulta previa.");
            e.bitacora.estado = 200;
            e.bitacora.lista = Collections.emptyList();
            fx(() -> { e.pulsar("btnActualizarBitacora"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("No hay registros")));
            comprobar(fx(() -> ((TextArea) e.nodo("taDetalleEvento")).getText().isEmpty()), "La lista vacia conservo un detalle anterior.");
            fx(() -> { e.pulsar("btnVolverMenu"); return null; });
            comprobar(fx(() -> e.existe("btnBitacora")), "La bitacora no regreso al menu.");
        }
    }

    private static void probarBitacoraTardiaY401() throws Exception {
        try (Entorno e = new Entorno()) {
            e.servicio.rol = "AUDITOR";
            e.acceder();
            e.bitacora.espera = new CountDownLatch(1);
            fx(() -> { e.pulsar("btnBitacora"); return null; });
            esperar(() -> e.bitacora.consultas.get() == 1);
            TableView<?> anterior = fx(() -> (TableView<?>) e.nodo("tvBitacora"));
            fx(() -> { e.pulsar("btnVolverMenu"); return null; });
            e.bitacora.espera.countDown();
            fx(() -> { e.pulsar("btnBitacora"); return null; });
            esperar(() -> fx(() -> ((TableView<?>) e.nodo("tvBitacora")).getItems().size() == 1));
            comprobar(fx(() -> anterior.getItems().isEmpty()), "Una respuesta tardia lleno una pantalla abandonada.");
            TableView<?> actual = fx(() -> (TableView<?>) e.nodo("tvBitacora"));
            e.bitacora.estado = 401;
            fx(() -> { e.pulsar("btnActualizarBitacora"); return null; });
            esperar(() -> fx(() -> e.existe("tfUsuario")));
            comprobar(e.servicio.ultimaSesion.getToken() == null && fx(() -> actual.getItems().isEmpty()),
                    "Un 401 conservo sesion o registros de bitacora.");
        }
        try (Entorno e = new Entorno()) {
            e.servicio.rol = "AUDITOR";
            e.servicio.vigencia = 1500;
            e.acceder();
            fx(() -> { e.pulsar("btnBitacora"); return null; });
            esperar(() -> fx(() -> ((TableView<?>) e.nodo("tvBitacora")).getItems().size() == 1));
            TableView<?> tabla = fx(() -> (TableView<?>) e.nodo("tvBitacora"));
            esperar(() -> fx(() -> e.existe("tfUsuario")));
            comprobar(fx(() -> tabla.getItems().isEmpty()), "Expirar conservo datos de bitacora.");
        }
    }

    private static void probarBitacoraSinPermiso() throws Exception {
        for (String rol : new String[] {"OPERADOR", "AUTORIZADOR"}) {
            try (Entorno e = new Entorno()) {
                e.servicio.rol = rol;
                e.acceder();
                fx(() -> { e.aplicacion.abrirBitacora(); e.aplicacion.validarBitacora(); return null; });
                comprobar(fx(() -> !e.nodo("btnBitacora").isVisible() && !e.nodo("btnBitacora").isManaged()
                        && !e.existe("tvBitacora")) && e.bitacora.consultas.get() == 0 && e.bitacora.auditorias.get() == 0,
                        "Un rol ajeno accedio a la bitacora desde el cliente.");
            }
        }
    }

    private static void probarAuditoriaBitacora() throws Exception {
        try (Entorno e = new Entorno()) {
            e.abrirBitacoraAuditor();
            comprobar(fx(() -> e.integridad(0).equals("Sin validar")), "Consultar marco los registros como validados.");
            RegistroBitacora revisado = new RegistroBitacora(3000000000L, "fecha", null, "actor", "ACCION", "RECURSO", "EXITO",
                    "Contenido realmente revisado", "anterior", "actual");
            RegistroBitacora siguiente = new RegistroBitacora(3000000001L, "fecha", null, "actor", "ACCION", "RECURSO", "EXITO",
                    "Siguiente registro", "actual", "siguiente");
            e.bitacora.resultados = Arrays.asList(new ResultadoAuditoria(revisado, false, "El contenido no coincide."),
                    new ResultadoAuditoria(siguiente, true, ""));
            e.bitacora.esperaAuditoria = new CountDownLatch(1);
            fx(() -> { e.pulsar("btnValidarBitacora"); e.pulsar("btnValidarBitacora"); e.pulsar("btnActualizarBitacora"); return null; });
            esperar(() -> e.bitacora.auditorias.get() == 1);
            comprobar(fx(() -> e.nodo("btnValidarBitacora").isDisabled() && e.nodo("btnActualizarBitacora").isDisabled())
                    && e.bitacora.consultas.get() == 1, "No se bloquearon solicitudes simultaneas durante la auditoria.");
            e.bitacora.esperaAuditoria.countDown();
            esperar(() -> fx(() -> e.texto("lbEstado").contains("Inválidos: 1")));
            fx(() -> {
                TableView<?> tabla = (TableView<?>) e.nodo("tvBitacora");
                comprobar(tabla.getItems().size() == 2 && e.integridad(0).equals("Inválido") && e.integridad(1).equals("Válido"),
                        "No se mostraron resultados por registro.");
                tabla.getSelectionModel().select(0);
                String detalle = ((TextArea) e.nodo("taDetalleEvento")).getText();
                comprobar(detalle.contains("Contenido realmente revisado") && detalle.contains("Motivo: El contenido no coincide.")
                        && !detalle.contains("Detalle | completo"), "Se mezclaron resultados con una consulta anterior.");
                return null;
            });
            e.bitacora.estado = 503;
            fx(() -> { e.pulsar("btnValidarBitacora"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("No se pudo")));
            comprobar(fx(() -> e.integridad(0).equals("Inválido") && !e.nodo("btnValidarBitacora").isDisabled()),
                    "El error descarto el ultimo resultado o impidio reintentar.");
            e.bitacora.estado = 200;
            fx(() -> { e.pulsar("btnActualizarBitacora"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("Registros consultados")));
            comprobar(fx(() -> e.integridad(0).equals("Sin validar")
                    && ((TextArea) e.nodo("taDetalleEvento")).getText().isEmpty()), "Actualizar conservo resultados anteriores.");
            e.bitacora.resultados = Collections.singletonList(new ResultadoAuditoria(e.bitacora.lista.get(0), true, ""));
            fx(() -> { e.pulsar("btnValidarBitacora"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("Válidos: 1. Inválidos: 0")));
            comprobar(fx(() -> e.integridad(0).equals("Válido")), "No se mostro una auditoria integra.");
            e.bitacora.resultados = Collections.emptyList();
            fx(() -> { e.pulsar("btnValidarBitacora"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("Revisados: 0")));
            comprobar(fx(() -> ((TableView<?>) e.nodo("tvBitacora")).getItems().isEmpty()), "La auditoria vacia conservo filas antiguas.");
        }
    }

    private static void probarAuditoriaTardiaY401() throws Exception {
        try (Entorno e = new Entorno()) {
            e.abrirBitacoraAuditor();
            e.bitacora.esperaAuditoria = new CountDownLatch(1);
            fx(() -> { e.pulsar("btnValidarBitacora"); return null; });
            esperar(() -> e.bitacora.auditorias.get() == 1);
            TableView<?> antigua = fx(() -> (TableView<?>) e.nodo("tvBitacora"));
            fx(() -> { e.pulsar("btnVolverMenu"); return null; });
            e.bitacora.esperaAuditoria.countDown();
            fx(() -> { e.pulsar("btnBitacora"); return null; });
            esperar(() -> fx(() -> e.texto("lbEstado").contains("Registros consultados")));
            comprobar(fx(() -> antigua.getItems().isEmpty() && e.integridad(0).equals("Sin validar")),
                    "La auditoria tardia cambio una pantalla nueva o conservo datos abandonados.");
            e.bitacora.estado = 401;
            fx(() -> { e.pulsar("btnValidarBitacora"); return null; });
            esperar(() -> fx(() -> e.existe("tfUsuario")));
            comprobar(e.servicio.ultimaSesion.getToken() == null, "Una auditoria con 401 conservo la sesion.");
        }
    }

    private static final class BitacoraControlada extends ServicioBitacora {
        private final AtomicInteger consultas = new AtomicInteger();
        private volatile CountDownLatch espera = new CountDownLatch(0);
        private volatile int estado = 200;
        private volatile boolean fallar;
        private final AtomicInteger auditorias = new AtomicInteger();
        private volatile CountDownLatch esperaAuditoria = new CountDownLatch(0);
        private volatile List<ResultadoAuditoria> resultados;
        private volatile List<RegistroBitacora> lista = Collections.singletonList(new RegistroBitacora(
                3000000000L, "fecha alterada", null, "Usuario | á", "CONSULTA", "ORDEN:42", "ERROR",
                "Detalle | completo\nSegunda línea", "hash alterado", ""));

        @Override
        public List<RegistroBitacora> consultar(String token) throws Exception {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("La bitacora bloqueo JavaFX."); }
            if (token == null) { throw new AssertionError("La bitacora se consulto sin token."); }
            consultas.incrementAndGet();
            List<RegistroBitacora> captura = lista;
            if (!espera.await(10, TimeUnit.SECONDS)) { throw new IOException("Tiempo agotado."); }
            if (fallar) { throw new IOException("Sin conexion de prueba."); }
            if (estado != 200) { throw new ErrorBitacoraException(estado, "ERROR_CONTROLADO"); }
            return captura;
        }

        @Override
        public List<ResultadoAuditoria> validar(String token) throws Exception {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("La auditoria bloqueo JavaFX."); }
            if (token == null) { throw new AssertionError("La auditoria se ejecuto sin token."); }
            auditorias.incrementAndGet();
            List<ResultadoAuditoria> captura = resultados == null
                    ? Collections.singletonList(new ResultadoAuditoria(lista.get(0), true, "")) : resultados;
            if (!esperaAuditoria.await(10, TimeUnit.SECONDS)) { throw new IOException("Tiempo agotado."); }
            if (fallar) { throw new IOException("Sin conexion de prueba."); }
            if (estado != 200) { throw new ErrorBitacoraException(estado, "ERROR_CONTROLADO"); }
            return captura;
        }
    }

    private static void esperar(Callable<Boolean> condicion) throws Exception {
        long limite = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!condicion.call()) {
            if (System.nanoTime() > limite) { throw new AssertionError("No se completo la operacion asincrona."); }
            Thread.sleep(10);
        }
    }

    private static void comprobar(boolean condicion, String mensaje) {
        if (!condicion) { throw new AssertionError(mensaje); }
        pruebas++;
    }

    private static void comprobarBorrado(char[] captura) {
        for (char caracter : captura) { if (caracter != '\0') { throw new AssertionError("Se conservo un secreto."); } }
        pruebas++;
    }

    private static final class ServicioControlado extends ServicioSesion {
        private final Configuracion configuracion;
        private final AtomicInteger inicios = new AtomicInteger();
        private final AtomicInteger verificaciones = new AtomicInteger();
        private final AtomicInteger cierres = new AtomicInteger();
        private final AtomicInteger cargas = new AtomicInteger();
        private volatile CountDownLatch inicio = new CountDownLatch(0);
        private volatile CountDownLatch verificacion = new CountDownLatch(0);
        private volatile char[] captura;
        private volatile Sesion ultimaSesion;
        private volatile LlavesLocales ultimasLlaves;
        private volatile String tokenCerrado;
        private volatile String rol = "OPERADOR";
        private volatile int estadoMfa = 200;
        private volatile long vigencia = 60000;
        private volatile boolean fallarCierre;

        private ServicioControlado(Configuracion configuracion) { this.configuracion = configuracion; }

        @Override
        public String iniciar(String usuario, SecretoTemporal contrasena) throws Exception {
            fueraDeFx();
            inicios.incrementAndGet();
            return contrasena.usarConResultado(datos -> {
                captura = datos;
                if (!inicio.await(10, TimeUnit.SECONDS)) { throw new IOException("Tiempo de prueba agotado."); }
                return "referencia-de-prueba";
            });
        }

        @Override
        public Sesion verificar(String desafio, SecretoTemporal codigo) throws Exception {
            fueraDeFx();
            verificaciones.incrementAndGet();
            return codigo.usarConResultado(datos -> {
                captura = datos;
                if (!verificacion.await(10, TimeUnit.SECONDS)) { throw new IOException("Tiempo de prueba agotado."); }
                if (estadoMfa != 200) {
                    throw new ErrorSesionException(estadoMfa, estadoMfa == 422 ? "CODIGO_INCORRECTO" : "CODIGO_EXPIRADO");
                }
                byte[] acceso = DatosSesion.codificarAcceso("token-de-prueba", 1, "operador01", rol,
                        System.currentTimeMillis() + vigencia);
                try { ultimaSesion = new Sesion(DatosSesion.leerAcceso(acceso)); return ultimaSesion; }
                finally { Arrays.fill(acceso, (byte) 0); }
            });
        }

        @Override
        public void cerrar(String token) throws Exception {
            fueraDeFx();
            tokenCerrado = token;
            cierres.incrementAndGet();
            if (fallarCierre) { throw new IOException("Sin conexion de prueba."); }
        }

        @Override
        public LlavesLocales cargarLlaves() throws Exception {
            fueraDeFx();
            cargas.incrementAndGet();
            ultimasLlaves = LlavesLocales.cargar(configuracion);
            return ultimasLlaves;
        }

        private void fueraDeFx() {
            if (Platform.isFxApplicationThread()) { throw new AssertionError("Se bloqueo el hilo de interfaz."); }
        }
    }

    private static final class Entorno implements AutoCloseable {
        private final Path temporal = Files.createTempDirectory("securevault-interfaz-");
        private final ServicioControlado servicio;
        private final SecureVaultCliente aplicacion;
        private final OrdenesControladas ordenes = new OrdenesControladas();
        private final VisorControlado visor = new VisorControlado();
        private final BitacoraControlada bitacora = new BitacoraControlada();
        private final Stage ventana;

        private Entorno() throws Exception {
            KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
            generador.initialize(2048);
            KeyPair par = generador.generateKeyPair();
            Files.write(temporal.resolve("privada.key"), par.getPrivate().getEncoded());
            Files.write(temporal.resolve("publica.key"), par.getPublic().getEncoded());
            Path archivo = temporal.resolve("cliente.properties.local");
            Files.write(archivo, ("proxy.host=127.0.0.1\nproxy.puerto=5000\ntiempo.conexion.ms=1000"
                    + "\ntiempo.respuesta.ms=1000\ntrama.maximo.bytes=65536\nllave.publica.servidor.ruta=publica.key"
                    + "\nllave.privada.usuario.ruta=privada.key\n").getBytes(StandardCharsets.UTF_8));
            servicio = new ServicioControlado(Configuracion.cargar(archivo));
            aplicacion = fx(() -> new SecureVaultCliente(servicio, ordenes, visor, bitacora));
            ventana = fx(() -> { Stage stage = new Stage(); stage.setX(-10000); aplicacion.start(stage); return stage; });
        }

        private Node nodo(String id) { return ventana.getScene().getRoot().lookup("#" + id); }
        private boolean existe(String id) { return nodo(id) != null; }
        private String texto(String id) { return ((Label) nodo(id)).getText(); }
        private void pulsar(String id) { ((Button) nodo(id)).fire(); }
        private String integridad(int fila) { return ((TableView<?>) nodo("tvBitacora")).getColumns().get(6).getCellData(fila).toString(); }

        private void capturarLogin() throws Exception {
            fx(() -> {
                ((TextField) nodo("tfUsuario")).setText("operador01");
                Event.fireEvent(nodo("pnContrasena"), new KeyEvent(KeyEvent.KEY_TYPED, "clave", "", KeyCode.UNDEFINED,
                        false, false, false, false));
                pulsar("btnContinuar");
                return null;
            });
        }

        private void capturarMfa() throws Exception {
            fx(() -> {
                for (int i = 0; i < 6; i++) { pulsar("btn" + i); }
                pulsar("btnConfirmar");
                return null;
            });
        }

        private void acceder() throws Exception {
            capturarLogin();
            esperar(() -> fx(() -> existe("btnConfirmar")));
            capturarMfa();
            esperar(() -> fx(() -> existe("btnCerrarSesion")));
        }

        private void abrirBitacoraAuditor() throws Exception {
            servicio.rol = "AUDITOR";
            acceder();
            fx(() -> { pulsar("btnBitacora"); return null; });
            esperar(() -> fx(() -> existe("tvBitacora") && ((TableView<?>) nodo("tvBitacora")).getItems().size() == 1));
        }

        private void abrirRegistro() throws Exception {
            fx(() -> { pulsar("btnCargarLlaves"); return null; });
            esperar(() -> fx(() -> !nodo("btnNuevaOrden").isDisabled()));
            fx(() -> { pulsar("btnNuevaOrden"); return null; });
        }

        private void abrirDetalleAutorizador() throws Exception {
            servicio.rol = "AUTORIZADOR";
            ordenes.lista = Collections.singletonList(new OrdenResumen(42, "solicitante01", "12.50",
                    "Empresa | Norte", "PENDIENTE", 1800000000000L));
            acceder();
            fx(() -> { pulsar("btnCargarLlaves"); return null; });
            esperar(() -> fx(() -> texto("lbEstado").equals("Llaves cargadas.")));
            fx(() -> { pulsar("btnConsultarOrdenes"); return null; });
            esperar(() -> fx(() -> ((TableView<?>) nodo("tvOrdenes")).getItems().size() == 1));
            fx(() -> {
                ((TableView<?>) nodo("tvOrdenes")).getSelectionModel().select(0); pulsar("btnDetalle"); return null;
            });
            esperar(() -> fx(() -> existe("tvRespaldos")));
        }

        private void prepararOrden() throws Exception {
            Path archivo = temporal.resolve("respaldo.pdf");
            Files.write(archivo, "%PDF-1.4".getBytes(StandardCharsets.US_ASCII));
            fx(() -> {
                ((TextField) nodo("tfMonto")).setText("12.5");
                ((TextField) nodo("tfBeneficiario")).setText("Empresa | Norte");
                ((TextArea) nodo("taDescripcion")).setText("Compra mensual");
                java.lang.reflect.Field campo = SecureVaultCliente.class.getDeclaredField("registro");
                campo.setAccessible(true);
                ((FXMLRegistrarOrdenController) campo.get(aplicacion)).agregarDocumentos(Collections.singletonList(archivo));
                return null;
            });
            esperar(() -> fx(() -> ((TableView<?>) nodo("tvDocumentos")).getItems().size() == 1));
        }

        @Override
        public void close() throws Exception {
            servicio.inicio.countDown();
            servicio.verificacion.countDown();
            ordenes.espera.countDown();
            ordenes.esperaConsulta.countDown();
            ordenes.esperaResolucion.countDown();
            visor.espera.countDown();
            bitacora.espera.countDown();
            bitacora.esperaAuditoria.countDown();
            fx(() -> { ventana.close(); aplicacion.stop(); return null; });
            try (Stream<Path> archivos = Files.walk(temporal)) {
                for (Path archivo : (Iterable<Path>) archivos.sorted(Comparator.reverseOrder())::iterator) { Files.delete(archivo); }
            }
        }
    }
}
