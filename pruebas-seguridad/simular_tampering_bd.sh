#!/usr/bin/env bash
# ==============================================================================
# SecureVault — Simulador Controlado de Ataques en Base de Datos (PS-02 y PS-03)
# ------------------------------------------------------------------------------
# Script reproducible para evaluar los controles de integridad y no repudio:
#   1) PS-02: Tampering directo en bitacora_seguridad (deteccion SHA-256)
#   2) PS-03: Alteracion de 1 caracter en firma_solicitante (no repudio RSA)
#   3) Menor privilegio: intento de UPDATE con sv_core_app (ERROR 1142)
#
# Caracteristicas de seguridad del script:
#   - Sin credenciales ni rutas personales hardcodeadas.
#   - Captura oculta de contrasena (read -rsp) y limpieza al finalizar.
#   - Restauracion automatica garantizada mediante trap (incluso ante Ctrl+C).
#
# Variables opcionales:
#   SV_DB_HOST (default: 127.0.0.1)
#   SV_DB_PORT (default: 3306)
#   SV_DB_NAME (default: securevault_db)
#   SV_DB_ADMIN_USER (default: sv_admin)
#   SV_DB_APP_USER   (default: sv_core_app)
#   SV_MYSQL_SSL_OPT (ej. "--skip-ssl" si se usa cliente MariaDB contra MySQL 8)
# ==============================================================================
set -euo pipefail

DB_HOST="${SV_DB_HOST:-127.0.0.1}"
DB_PORT="${SV_DB_PORT:-3306}"
DB_NAME="${SV_DB_NAME:-securevault_db}"
DB_ADMIN_USER="${SV_DB_ADMIN_USER:-sv_admin}"
DB_APP_USER="${SV_DB_APP_USER:-sv_core_app}"
SSL_OPT="${SV_MYSQL_SSL_OPT:-}"

ORIG_BITACORA_ID=""
ORIG_BITACORA_DETALLE=""
ORIG_ORDEN_ID=""
ORIG_ORDEN_FIRMA=""
ADMIN_PWD=""

mysql_admin() {
  local args=(-h "$DB_HOST" -P "$DB_PORT" -u "$DB_ADMIN_USER")
  if [[ -n "$SSL_OPT" ]]; then
    args+=("$SSL_OPT")
  fi
  args+=("$DB_NAME")
  MYSQL_PWD="$ADMIN_PWD" mysql "${args[@]}" "$@"
}

restaurar_todo() {
  if [[ -n "$ORIG_BITACORA_ID" ]]; then
    local esc="${ORIG_BITACORA_DETALLE//\'/\'\'}"
    mysql_admin -e "UPDATE bitacora_seguridad SET detalle = '${esc}' WHERE id_evento = ${ORIG_BITACORA_ID};" >/dev/null 2>&1 || true
    echo ""
    echo "[RESTAURACION] bitacora_seguridad (id_evento=${ORIG_BITACORA_ID}) restaurada a su valor original."
    ORIG_BITACORA_ID=""
  fi
  if [[ -n "$ORIG_ORDEN_ID" ]]; then
    local esc_f="${ORIG_ORDEN_FIRMA//\'/\'\'}"
    mysql_admin -e "UPDATE ordenes SET firma_solicitante = '${esc_f}' WHERE id_orden = ${ORIG_ORDEN_ID};" >/dev/null 2>&1 || true
    echo "[RESTAURACION] ordenes (id_orden=${ORIG_ORDEN_ID}) firma_solicitante restaurada a su valor original."
    ORIG_ORDEN_ID=""
  fi
  ADMIN_PWD=""
}

trap restaurar_todo EXIT INT TERM

echo "========================================================================"
echo "  SECUREVAULT — PRUEBAS CONTROLADAS DE TAMPERING Y MENOR PRIVILEGIO"
echo "========================================================================"
echo "Servidor MySQL destino: ${DB_HOST}:${DB_PORT} / BD: ${DB_NAME}"
echo ""

read -rp "Host MySQL [${DB_HOST}]: " in_host
DB_HOST="${in_host:-$DB_HOST}"
read -rp "Puerto MySQL [${DB_PORT}]: " in_port
DB_PORT="${in_port:-$DB_PORT}"
read -rp "Usuario administrativo [${DB_ADMIN_USER}]: " in_user
DB_ADMIN_USER="${in_user:-$DB_ADMIN_USER}"
read -rsp "Contrasena de ${DB_ADMIN_USER} (oculta): " ADMIN_PWD
echo ""

if ! mysql_admin -e "SELECT 1;" >/dev/null 2>&1; then
  echo "[ERROR] No se pudo conectar a MySQL (${DB_HOST}:${DB_PORT})."
  echo "        Si usas cliente MariaDB contra MySQL 8, ejecuta con: SV_MYSQL_SSL_OPT=--skip-ssl $0"
  exit 1
fi
echo "[OK] Conexion administrativa verificada."

prueba_ps02_bitacora() {
  echo ""
  echo "------------------------------------------------------------------------"
  echo "  PASO PS-02: TAMPERING DIRECTO EN bitacora_seguridad (CADENA SHA-256)"
  echo "------------------------------------------------------------------------"
  local id_ev
  id_ev="$(mysql_admin -N -s -e "SELECT MIN(id_evento) FROM bitacora_seguridad;")"
  if [[ -z "$id_ev" || "$id_ev" == "NULL" ]]; then
    echo "[AVISO] No hay eventos en bitacora_seguridad. Inicia sesion primero en el cliente."
    return
  fi

  ORIG_BITACORA_DETALLE="$(mysql_admin -N -s -e "SELECT detalle FROM bitacora_seguridad WHERE id_evento = ${id_ev};")"
  ORIG_BITACORA_ID="$id_ev"

  echo "[1/3] Estado original del registro:"
  mysql_admin -t -e "SELECT id_evento, accion, detalle FROM bitacora_seguridad WHERE id_evento = ${id_ev};"

  echo "[2/3] Ejecutando alteracion simulada (UPDATE directo en MySQL)..."
  mysql_admin -e "UPDATE bitacora_seguridad SET detalle = 'ALTERADO_PRUEBA_PS02' WHERE id_evento = ${id_ev};"
  mysql_admin -t -e "SELECT id_evento, accion, detalle FROM bitacora_seguridad WHERE id_evento = ${id_ev};"

  echo ""
  echo ">>> ACCION EN LA APP:"
  echo "    Inicia sesion como auditor01 -> Bitacora -> pulsa 'Validar'."
  echo "    Verifica la alerta roja (Invalidos: 1) y el registro #${id_ev} marcado como 'Invalido'."
  read -rp "Presiona ENTER cuando termines de verificar para RESTAURAR la bitacora..."

  echo "[3/3] Restaurando registro original..."
  local esc="${ORIG_BITACORA_DETALLE//\'/\'\'}"
  mysql_admin -e "UPDATE bitacora_seguridad SET detalle = '${esc}' WHERE id_evento = ${id_ev};"
  ORIG_BITACORA_ID=""
  mysql_admin -t -e "SELECT id_evento, accion, detalle FROM bitacora_seguridad WHERE id_evento = ${id_ev};"
  echo "[OK] Bitacora restaurada. Vuelve a pulsar 'Validar' en el Auditor (debe volver a Invalidos: 0)."
}

prueba_ps03_firma() {
  echo ""
  echo "------------------------------------------------------------------------"
  echo "  PASO PS-03: ALTERACION DE FIRMA DIGITAL EN ordenes (NO REPUDIO RSA)"
  echo "------------------------------------------------------------------------"
  local id_ord
  id_ord="$(mysql_admin -N -s -e "SELECT MAX(id_orden) FROM ordenes WHERE estado = 'PENDIENTE';")"
  if [[ -z "$id_ord" || "$id_ord" == "NULL" ]]; then
    echo "[AVISO] No existe ninguna orden en estado PENDIENTE. Registra una con operador01 primero."
    return
  fi

  ORIG_ORDEN_FIRMA="$(mysql_admin -N -s -e "SELECT firma_solicitante FROM ordenes WHERE id_orden = ${id_ord};")"
  ORIG_ORDEN_ID="$id_ord"

  echo "[1/3] Firma original de la orden #${id_ord}:"
  mysql_admin -t -e "SELECT id_orden, estado, LEFT(firma_solicitante, 28) AS firma_orig FROM ordenes WHERE id_orden = ${id_ord};"

  echo "[2/3] Alterando 1 solo caracter de firma_solicitante en MySQL..."
  mysql_admin -e "UPDATE ordenes SET firma_solicitante = CONCAT(IF(LEFT(firma_solicitante,1)='A','B','A'), SUBSTRING(firma_solicitante, 2)) WHERE id_orden = ${id_ord};"
  mysql_admin -t -e "SELECT id_orden, estado, LEFT(firma_solicitante, 28) AS firma_alterada FROM ordenes WHERE id_orden = ${id_ord};"

  echo ""
  echo ">>> ACCION EN LA APP:"
  echo "    1. Inicia sesion como autorizador01 o autorizador02 -> Cargar llaves -> abre orden #${id_ord}."
  echo "    2. Pulsa 'Autorizar' -> 'Confirmar y solicitar codigo'."
  echo "    3. Verifica que el servidor rechaza con FIRMA_SOLICITANTE_INVALIDA, deshabilita 'Autorizar'"
  echo "       y la orden permanece en estado PENDIENTE (registrado en bitacora)."
  read -rp "Presiona ENTER cuando termines de verificar para RESTAURAR la firma original..."

  echo "[3/3] Restaurando firma original de la orden #${id_ord}..."
  local esc_f="${ORIG_ORDEN_FIRMA//\'/\'\'}"
  mysql_admin -e "UPDATE ordenes SET firma_solicitante = '${esc_f}' WHERE id_orden = ${id_ord};"
  ORIG_ORDEN_ID=""
  mysql_admin -t -e "SELECT id_orden, estado, LEFT(firma_solicitante, 28) AS firma_restaurada FROM ordenes WHERE id_orden = ${id_ord};"
  echo "[OK] Firma restaurada limpiamente."
}

prueba_menor_privilegio() {
  echo ""
  echo "------------------------------------------------------------------------"
  echo "  PRUEBA DE MENOR PRIVILEGIO: UPDATE CON ${DB_APP_USER} (ERROR 1142)"
  echo "------------------------------------------------------------------------"
  local app_pwd
  read -rsp "Contrasena de ${DB_APP_USER} (oculta): " app_pwd
  echo ""
  local args=(-h "$DB_HOST" -P "$DB_PORT" -u "$DB_APP_USER")
  if [[ -n "$SSL_OPT" ]]; then
    args+=("$SSL_OPT")
  fi
  args+=("$DB_NAME")

  echo "Intentando: UPDATE bitacora_seguridad SET detalle='INTENTO' WHERE id_evento=1;"
  set +e
  MYSQL_PWD="$app_pwd" mysql "${args[@]}" -e "UPDATE bitacora_seguridad SET detalle='INTENTO' WHERE id_evento=1;"
  local rc=$?
  set -e
  app_pwd=""
  if [[ $rc -ne 0 ]]; then
    echo "[OK] MySQL bloqueo la modificacion con ERROR 1142 (menor privilegio verificado)."
  else
    echo "[ALERTA] El usuario ${DB_APP_USER} pudo modificar bitacora_seguridad. Revisa los GRANTs."
  fi
}

while true; do
  echo ""
  echo "Selecciona la prueba a ejecutar:"
  echo "  1) PS-02 — Tampering directo en bitacora_seguridad (y restauracion)"
  echo "  2) PS-03 — Alteracion de firma_solicitante en orden PENDIENTE (y restauracion)"
  echo "  3) Menor privilegio — Intento de UPDATE con ${DB_APP_USER} (ERROR 1142)"
  echo "  4) Ejecutar las 3 pruebas en secuencia"
  echo "  0) Salir"
  read -rp "Opcion [1-4, 0]: " opcion
  case "$opcion" in
    1) prueba_ps02_bitacora ;;
    2) prueba_ps03_firma ;;
    3) prueba_menor_privilegio ;;
    4) prueba_ps02_bitacora; prueba_ps03_firma; prueba_menor_privilegio ;;
    0) break ;;
    *) echo "Opcion no valida." ;;
  esac
done
