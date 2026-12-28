#!/bin/sh
set -eu

# Instalador rapido de un solo comando para mi-chain (Linux, macOS, Raspberry Pi)
# Compatible con POSIX sh.

CHAIN_BASE_URL="${CHAIN_BASE_URL:-https://raw.githubusercontent.com/glarsistema-web/mi-chain/main}"
CHAIN_BOOTSTRAP="${CHAIN_BOOTSTRAP:-}"
CHAIN_INSTALL_DIR="${CHAIN_INSTALL_DIR:-$HOME/.local/share/mi-chain}"
CHAIN_BIN_DIR="${CHAIN_BIN_DIR:-$HOME/.local/bin}"
CHAIN_REGION="${CHAIN_REGION:-}"
CHAIN_PROFILE="${CHAIN_PROFILE:-pc}"
CHAIN_HYBRID_MODE="${CHAIN_HYBRID_MODE:-auto}"
CHAIN_PORT="${CHAIN_PORT:-3001}"
CHAIN_API_PORT="${CHAIN_API_PORT:-4001}"
CHAIN_LOCAL="${CHAIN_LOCAL:-0}"
CHAIN_AUTO_MINE="${CHAIN_AUTO_MINE:-1}"
CHAIN_ENABLE_SERVICE="${CHAIN_ENABLE_SERVICE:-}"
CHAIN_NO_START="${CHAIN_NO_START:-0}"
CHAIN_NO_MENU="${CHAIN_NO_MENU:-0}"
CHAIN_SKIP_NODE_DOWNLOAD="${CHAIN_SKIP_NODE_DOWNLOAD:-0}"
CHAIN_SERVICE_DIR="${CHAIN_SERVICE_DIR:-}"

TMP_ROOT=""

die() {
  printf '%s\n' "[ERROR] $*" >&2
  exit 1
}

cleanup() {
  if [ -n "$TMP_ROOT" ] && [ -d "$TMP_ROOT" ]; then
    rm -rf "$TMP_ROOT"
    TMP_ROOT=""
  fi
}

trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

is_enabled() {
  case "$1" in
    1|true|TRUE|yes|YES) return 0 ;;
    0|false|FALSE|no|NO|"") return 1 ;;
    *) die "Valor booleano no valido: '$1' (usa 0 o 1)." ;;
  esac
}

validate_port() {
  val="$1"
  label="$2"
  case "$val" in
    ''|*[!0-9]*) die "$label invalido: '$val'. Debe ser un numero entre 1 y 65535." ;;
  esac
  if [ "$val" -lt 1 ] || [ "$val" -gt 65535 ]; then
    die "$label invalido: '$val'. Debe estar entre 1 y 65535."
  fi
}

sh_quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

check_no_newlines() {
  nl_check="$(printf '%s' "$1" | tr -d '\r\n')"
  if [ "$nl_check" != "$1" ]; then
    die "$2 contiene saltos de linea no permitidos."
  fi
}

validate_base_url() {
  raw="$1"
  if [ -z "$raw" ]; then
    die "Falta CHAIN_BASE_URL. Ejemplo: CHAIN_BASE_URL='https://tu-servidor.com/mi-chain' sh install.sh"
  fi
  check_no_newlines "$raw" "CHAIN_BASE_URL"
  raw="${raw%/}"

  case "$raw" in
    https://*)
      rest="${raw#https://}"
      rest_noq="${rest%%\?*}"
      rest_nof="${rest_noq%%#*}"
      hostport="${rest_nof%%/*}"
      if [ -z "$hostport" ]; then
        die "CHAIN_BASE_URL no es una URL valida: $raw"
      fi
      BASE_SCHEME="https"
      ;;
    http://*)
      rest="${raw#http://}"
      rest_noq="${rest%%\?*}"
      rest_nof="${rest_noq%%#*}"
      hostport="${rest_nof%%/*}"
      case "$hostport" in
        *@*) die "Por seguridad, no se permite userinfo en URLs http://." ;;
      esac
      host="${hostport%%:*}"
      case "$host" in
        127.0.0.1|localhost) ;;
        *) die "Por seguridad, CHAIN_BASE_URL debe usar https:// (solo se permite http:// para 127.0.0.1 o localhost)." ;;
      esac
      BASE_SCHEME="http"
      ;;
    *)
      die "CHAIN_BASE_URL debe comenzar con https:// (o http:// solo en 127.0.0.1 / localhost)."
      ;;
  esac
  CHAIN_BASE_URL="$raw"
}

download_file() {
  url="$1"
  dest="$2"
  https_only="${3:-1}"

  if command -v curl >/dev/null 2>&1; then
    if [ "$https_only" -eq 1 ]; then
      curl -fsSL --proto '=https' --proto-redir '=https' -o "$dest" "$url"
    else
      curl -fsSL --proto '=https,http' -o "$dest" "$url"
    fi
    return 0
  fi

  if command -v wget >/dev/null 2>&1; then
    if [ "$https_only" -eq 1 ]; then
      if wget --help 2>&1 | grep -q -- '--https-only'; then
        wget -q --https-only -O "$dest" "$url"
      else
        case "$url" in
          https://*) wget -q -O "$dest" "$url" ;;
          *) die "Se requiere https:// para descargar $url" ;;
        esac
      fi
    else
      wget -q -O "$dest" "$url"
    fi
    return 0
  fi

  die "Se requiere curl o wget para descargar archivos."
}

calc_sha256() {
  target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{ print tolower($1) }'
    return 0
  fi
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{ print tolower($1) }'
    return 0
  fi
  if command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$target" | awk '{ print tolower($NF) }'
    return 0
  fi
  die "No se encontro sha256sum, shasum ni openssl para verificar SHA-256."
}

node_major_of() {
  bin_path="$1"
  if [ -z "$bin_path" ] || [ ! -x "$bin_path" ]; then
    printf '0\n'
    return 0
  fi
  ver="$("$bin_path" -v 2>/dev/null || true)"
  major="$(printf '%s' "$ver" | sed -n 's/^v\{0,1\}\([0-9][0-9]*\)\..*/\1/p' | sed -n '1p')"
  case "$major" in
    ''|*[!0-9]*) printf '0\n' ;;
    *) printf '%s\n' "$major" ;;
  esac
}

detect_node_platform() {
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"

  case "$os_raw" in
    Linux) os_part="linux" ;;
    Darwin) os_part="darwin" ;;
    *) die "Sistema operativo no soportado para descarga automatica de Node.js: $os_raw" ;;
  esac

  case "$arch_raw" in
    x86_64|amd64) arch_part="x64" ;;
    aarch64|arm64) arch_part="arm64" ;;
    *) die "Arquitectura no soportada para descarga automatica de Node.js: $arch_raw. Instala Node.js >= 20 LTS manualmente." ;;
  esac

  printf '%s-%s\n' "$os_part" "$arch_part"
}

install_portable_node() {
  plat="$(detect_node_platform)"
  node_dl_dir="$TMP_ROOT/node-dl"
  extract_dir="$node_dl_dir/extract"
  mkdir -p "$extract_dir"

  index_file="$node_dl_dir/index.json"
  printf '%s\n' '[INFO] Buscando ultima version oficial de Node.js LTS (>= 20)...'
  download_file "https://nodejs.org/dist/index.json" "$index_file" 1

  # Parsear index.json sin Python ni jq (compatible con GNU/BSD/BusyBox)
  lts_versions="$(tr -d '\r\n' < "$index_file" \
    | tr '}' '\n' \
    | awk '
      /"lts"[[:space:]]*:[[:space:]]*"/ {
        if (match($0, /"version"[[:space:]]*:[[:space:]]*"v[0-9]+\.[0-9]+\.[0-9]+"/)) {
          s = substr($0, RSTART, RLENGTH)
          sub(/.*"v/, "", s)
          sub(/".*/, "", s)
          split(s, p, ".")
          if (p[1] + 0 >= 20) {
            print p[1] "." p[2] "." p[3]
          }
        }
      }')"

  ver_num="$(printf '%s\n' "$lts_versions" | grep '^22\.' | LC_ALL=C sort -t. -k1,1nr -k2,2nr -k3,3nr | sed -n '1p' || true)"
  if [ -z "$ver_num" ]; then
    ver_num="$(printf '%s\n' "$lts_versions" | LC_ALL=C sort -t. -k1,1nr -k2,2nr -k3,3nr | sed -n '1p' || true)"
  fi
  if [ -z "$ver_num" ]; then
    die "No se encontro ninguna version LTS de Node.js >= 20 en nodejs.org."
  fi

  node_ver="v$ver_num"
  archive_name="node-$node_ver-$plat.tar.gz"
  shasums_file="$node_dl_dir/SHASUMS256.txt"
  archive_file="$node_dl_dir/$archive_name"

  printf '%s\n' "[INFO] Descargando $archive_name y SHASUMS256.txt desde nodejs.org..."
  download_file "https://nodejs.org/dist/$node_ver/SHASUMS256.txt" "$shasums_file" 1
  download_file "https://nodejs.org/dist/$node_ver/$archive_name" "$archive_file" 1

  expected_sha="$(awk -v f="$archive_name" '$2 == f || $2 == "*"f { print tolower($1); exit }' "$shasums_file")"
  if [ -z "$expected_sha" ]; then
    die "No se encontro el hash SHA-256 para $archive_name en SHASUMS256.txt. Instalacion abortada."
  fi

  actual_sha="$(calc_sha256 "$archive_file")"
  if [ "$actual_sha" != "$expected_sha" ]; then
    die "ERROR DE SEGURIDAD: La verificacion SHA-256 de $archive_name fallo (esperado=$expected_sha, obtenido=$actual_sha)."
  fi
  printf '%s\n' "[OK] SHA-256 verificado para $archive_name."

  if ! command -v tar >/dev/null 2>&1; then
    die "Se requiere tar para extraer Node.js portable."
  fi

  printf '%s\n' '[INFO] Extrayendo Node.js portable...'
  tar -xzf "$archive_file" -C "$extract_dir"

  extracted_dir="$extract_dir/node-$node_ver-$plat"
  if [ ! -x "$extracted_dir/bin/node" ]; then
    die "El archivo descargado de Node.js no contiene bin/node en la ruta esperada."
  fi

  mkdir -p "$RUNTIME_DIR"
  rm -rf "$RUNTIME_DIR/node"
  mv "$extracted_dir" "$RUNTIME_DIR/node"

  new_node="$RUNTIME_DIR/node/bin/node"
  if [ "$(node_major_of "$new_node")" -lt 20 ]; then
    die "El binario node instalado no responde con version >= 20."
  fi
  NODE_BIN="$new_node"
}

write_launcher() {
  launcher_path="$1"
  shift
  {
    printf '%s\n' '#!/bin/sh'
    printf 'exec'
    for arg in "$@"; do
      printf ' %s' "$(sh_quote "$arg")"
    done
    printf ' "$@"\n'
  } > "$launcher_path"
  chmod 755 "$launcher_path"
}

write_service_ctl() {
  ctl_path="$1"
  os_name="$(uname -s)"
  if [ "$os_name" = "Darwin" ]; then
    svc_os="darwin"
    default_svc_dir="$HOME/Library/LaunchAgents"
    svc_file_name="com.mi-chain.node.plist"
  else
    svc_os="linux"
    default_svc_dir="$HOME/.config/systemd/user"
    svc_file_name="mi-chain.service"
  fi
  if [ -n "$CHAIN_SERVICE_DIR" ]; then
    eff_svc_dir="$CHAIN_SERVICE_DIR"
    svc_dir_override=1
  else
    eff_svc_dir="$default_svc_dir"
    svc_dir_override=0
  fi

  {
    printf '%s\n' '#!/bin/sh'
    printf '%s\n' 'set -eu'
    printf 'SVC_OS=%s\n' "$(sh_quote "$svc_os")"
    printf 'SVC_DIR=%s\n' "$(sh_quote "$eff_svc_dir")"
    printf 'SVC_FILE=%s\n' "$(sh_quote "$eff_svc_dir/$svc_file_name")"
    printf 'SVC_OVERRIDE=%s\n' "$(sh_quote "$svc_dir_override")"
    printf 'NODO_BIN=%s\n' "$(sh_quote "$CHAIN_BIN_DIR/chain-nodo")"
    printf 'DATA_DIR=%s\n' "$(sh_quote "$DATA_DIR")"
    printf 'PID_FILE=%s\n' "$(sh_quote "$DATA_DIR/node.pid")"
    printf 'LOG_FILE=%s\n' "$(sh_quote "$DATA_DIR/node.log")"
    printf 'API_PORT=%s\n' "$(sh_quote "$CHAIN_API_PORT")"
    printf 'API_URL=%s\n' "$(sh_quote "http://127.0.0.1:$CHAIN_API_PORT/status")"
    cat <<'EOF'

ACTION="status"
JSON_OUT=0
for arg in "$@"; do
  case "$arg" in
    --json|-json|-Json) JSON_OUT=1 ;;
    enable|disable|start|stop|status) ACTION="$arg" ;;
    *) printf '%s\n' "[ERROR] Accion no valida: $arg (usa enable, disable, start, stop o status)" >&2; exit 1 ;;
  esac
done

json_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

xml_escape() {
  printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g'
}

systemd_quote() {
  esc="$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g; s/%/%%/g')"
  printf '"%s"' "$esc"
}

read_pid() {
  if [ ! -f "$PID_FILE" ]; then
    printf ''
    return 0
  fi
  p="$(sed -n '1p' "$PID_FILE" 2>/dev/null | tr -d '[:space:]' || true)"
  case "$p" in
    ''|*[!0-9]*) printf '' ;;
    *) printf '%s' "$p" ;;
  esac
}

is_our_node_pid() {
  p="$1"
  [ -n "$p" ] || return 1
  kill -0 "$p" 2>/dev/null || return 1
  comm="$(ps -p "$p" -o comm= 2>/dev/null | tr -d '[:space:]' || true)"
  case "$comm" in
    *node*) return 0 ;;
    *) return 1 ;;
  esac
}

api_alive() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 2 "$API_URL" >/dev/null 2>&1 && return 0
    return 1
  fi
  if command -v wget >/dev/null 2>&1; then
    wget -q --timeout=2 -O /dev/null "$API_URL" >/dev/null 2>&1 && return 0
    return 1
  fi
  return 1
}

have_systemd_user() {
  [ "$SVC_OS" = "linux" ] || return 1
  [ "$SVC_OVERRIDE" = "0" ] || return 1
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl --user show-environment >/dev/null 2>&1 || return 1
  return 0
}

have_launchctl() {
  [ "$SVC_OS" = "darwin" ] || return 1
  [ "$SVC_OVERRIDE" = "0" ] || return 1
  command -v launchctl >/dev/null 2>&1 || return 1
  return 0
}

print_status() {
  msg="$1"
  startup_en="false"
  [ -f "$SVC_FILE" ] && startup_en="true"

  pid_val="$(read_pid)"
  pid_ok=0
  if is_our_node_pid "$pid_val"; then
    pid_ok=1
  fi
  api_ok=0
  if api_alive; then
    api_ok=1
  fi
  running="false"
  if [ "$pid_ok" -eq 1 ] || [ "$api_ok" -eq 1 ]; then
    running="true"
  fi
  pid_json="null"
  if [ "$pid_ok" -eq 1 ]; then
    pid_json="$pid_val"
  fi

  if [ "$JSON_OUT" -eq 1 ]; then
    printf '{"startupEnabled":%s,"running":%s,"pid":%s,"apiPort":%s,"logPath":"%s","startupPath":"%s"}\n' \
      "$startup_en" "$running" "$pid_json" "$API_PORT" "$(json_escape "$LOG_FILE")" "$(json_escape "$SVC_FILE")"
  else
    if [ -n "$msg" ]; then
      printf '%s\n' "$msg"
    fi
    run_txt="DETENIDO"
    [ "$running" = "true" ] && run_txt="ACTIVO"
    en_txt="INACTIVO"
    [ "$startup_en" = "true" ] && en_txt="ACTIVO"
    pid_txt="n/a"
    [ "$pid_ok" -eq 1 ] && pid_txt="$pid_val"
    printf 'Nodo en segundo plano : %s (PID=%s, API=127.0.0.1:%s)\n' "$run_txt" "$pid_txt" "$API_PORT"
    printf 'Inicio al encender PC : %s\n' "$en_txt"
    printf 'Archivo de log        : %s\n' "$LOG_FILE"
  fi
}

case "$ACTION" in
  enable)
    mkdir -p "$SVC_DIR" "$DATA_DIR"
    if [ "$SVC_OS" = "darwin" ]; then
      {
        printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?>'
        printf '%s\n' '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
        printf '%s\n' '<plist version="1.0"><dict>'
        printf '%s\n' '  <key>Label</key><string>com.mi-chain.node</string>'
        printf '%s\n' '  <key>ProgramArguments</key><array>'
        printf '    <string>%s</string>\n' "$(xml_escape "$NODO_BIN")"
        printf '%s\n' '  </array>'
        printf '%s\n' '  <key>RunAtLoad</key><true/>'
        printf '%s\n' '  <key>KeepAlive</key><true/>'
        printf '  <key>StandardOutPath</key><string>%s</string>\n' "$(xml_escape "$LOG_FILE")"
        printf '  <key>StandardErrorPath</key><string>%s</string>\n' "$(xml_escape "$LOG_FILE")"
        printf '%s\n' '</dict></plist>'
      } > "$SVC_FILE"
      if have_launchctl; then
        launchctl load -w "$SVC_FILE" >/dev/null 2>&1 || true
      fi
    else
      {
        printf '%s\n' '[Unit]'
        printf '%s\n' 'Description=mi-chain nodo P2P'
        printf '%s\n' 'After=network-online.target'
        printf '\n%s\n' '[Service]'
        printf '%s\n' 'Type=simple'
        printf 'ExecStart=%s\n' "$(systemd_quote "$NODO_BIN")"
        printf '%s\n' 'Restart=always'
        printf '%s\n' 'RestartSec=5'
        printf 'StandardOutput=append:%s\n' "$LOG_FILE"
        printf 'StandardError=append:%s\n' "$LOG_FILE"
        printf '\n%s\n' '[Install]'
        printf '%s\n' 'WantedBy=default.target'
      } > "$SVC_FILE"
      if have_systemd_user; then
        systemctl --user daemon-reload >/dev/null 2>&1 || true
        systemctl --user enable mi-chain.service >/dev/null 2>&1 || true
      fi
    fi
    print_status "[OK] Inicio automatico activado: $SVC_FILE"
    ;;
  disable)
    if have_launchctl && [ -f "$SVC_FILE" ]; then
      launchctl unload -w "$SVC_FILE" >/dev/null 2>&1 || true
    fi
    if have_systemd_user; then
      systemctl --user disable mi-chain.service >/dev/null 2>&1 || true
    fi
    rm -f "$SVC_FILE"
    print_status "[OK] Inicio automatico desactivado."
    ;;
  start)
    cur_pid="$(read_pid)"
    if is_our_node_pid "$cur_pid" || api_alive; then
      print_status "[OK] El nodo ya esta ejecutandose."
      exit 0
    fi
    rm -f "$PID_FILE"
    mkdir -p "$DATA_DIR"
    if have_systemd_user && [ -f "$SVC_FILE" ]; then
      systemctl --user start mi-chain.service >/dev/null 2>&1 || true
    elif have_launchctl && [ -f "$SVC_FILE" ]; then
      launchctl start com.mi-chain.node >/dev/null 2>&1 || true
    else
      nohup "$NODO_BIN" >> "$LOG_FILE" 2>&1 < /dev/null &
    fi
    i=0
    while [ "$i" -lt 25 ]; do
      if api_alive; then break; fi
      sleep 0.2 2>/dev/null || sleep 1
      i=$((i + 1))
    done
    print_status "[OK] Nodo iniciado en segundo plano."
    ;;
  stop)
    if have_systemd_user; then
      systemctl --user stop mi-chain.service >/dev/null 2>&1 || true
    fi
    if have_launchctl; then
      launchctl stop com.mi-chain.node >/dev/null 2>&1 || true
    fi
    cur_pid="$(read_pid)"
    if is_our_node_pid "$cur_pid"; then
      kill "$cur_pid" 2>/dev/null || true
      i=0
      while [ "$i" -lt 20 ]; do
        kill -0 "$cur_pid" 2>/dev/null || break
        sleep 0.1 2>/dev/null || sleep 1
        i=$((i + 1))
      done
    fi
    rm -f "$PID_FILE"
    print_status "[OK] Nodo detenido."
    ;;
  status)
    print_status ""
    ;;
esac
EOF
  } > "$ctl_path"
  chmod 755 "$ctl_path"
}

# --- Validaciones iniciales ---
validate_base_url "$CHAIN_BASE_URL"
validate_port "$CHAIN_PORT" "CHAIN_PORT"
validate_port "$CHAIN_API_PORT" "CHAIN_API_PORT"

[ -n "$CHAIN_INSTALL_DIR" ] || die "CHAIN_INSTALL_DIR no puede estar vacio."
[ -n "$CHAIN_BIN_DIR" ] || die "CHAIN_BIN_DIR no puede estar vacio."
check_no_newlines "$CHAIN_INSTALL_DIR" "CHAIN_INSTALL_DIR"
check_no_newlines "$CHAIN_BIN_DIR" "CHAIN_BIN_DIR"

if [ -n "$CHAIN_BOOTSTRAP" ]; then
  check_no_newlines "$CHAIN_BOOTSTRAP" "CHAIN_BOOTSTRAP"
  old_ifs="$IFS"
  IFS=','
  for boot_item in $CHAIN_BOOTSTRAP; do
    boot_trimmed="$(printf '%s' "$boot_item" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -n "$boot_trimmed" ] || continue
    case "$boot_trimmed" in
      ws://*|wss://*) ;;
      *) IFS="$old_ifs"; die "CHAIN_BOOTSTRAP debe usar ws:// o wss:// (recibido: $boot_trimmed)." ;;
    esac
  done
  IFS="$old_ifs"
fi

CHAIN_PROFILE="$(printf '%s' "$CHAIN_PROFILE" | tr '[:upper:]' '[:lower:]')"
case "$CHAIN_PROFILE" in
  pc|mobile) ;;
  *) die "CHAIN_PROFILE invalido: '$CHAIN_PROFILE'. Usa 'pc' o 'mobile'." ;;
esac

CHAIN_HYBRID_MODE="$(printf '%s' "$CHAIN_HYBRID_MODE" | tr '[:upper:]' '[:lower:]')"
case "$CHAIN_HYBRID_MODE" in
  auto|light|full) ;;
  *) die "CHAIN_HYBRID_MODE invalido: '$CHAIN_HYBRID_MODE'. Usa 'auto', 'light' o 'full'." ;;
esac

if [ -n "$CHAIN_REGION" ]; then
  check_no_newlines "$CHAIN_REGION" "CHAIN_REGION"
  case "$CHAIN_REGION" in
    *[!A-Za-z0-9._-]*) die "CHAIN_REGION invalida: '$CHAIN_REGION'. Usa solo letras, numeros, '.', '_' o '-'." ;;
  esac
fi

if [ -n "$CHAIN_SERVICE_DIR" ]; then
  check_no_newlines "$CHAIN_SERVICE_DIR" "CHAIN_SERVICE_DIR"
fi

LOCAL_FLAG=0
if is_enabled "$CHAIN_LOCAL"; then LOCAL_FLAG=1; fi
AUTO_MINE_FLAG=0
if is_enabled "$CHAIN_AUTO_MINE"; then AUTO_MINE_FLAG=1; fi
NO_START_FLAG=0
if is_enabled "$CHAIN_NO_START"; then NO_START_FLAG=1; fi
NO_MENU_FLAG=0
if is_enabled "$CHAIN_NO_MENU"; then NO_MENU_FLAG=1; fi
SKIP_NODE_FLAG=0
if is_enabled "$CHAIN_SKIP_NODE_DOWNLOAD"; then SKIP_NODE_FLAG=1; fi

APP_DIR="$CHAIN_INSTALL_DIR/app"
DATA_DIR="$CHAIN_INSTALL_DIR/data"
RUNTIME_DIR="$CHAIN_INSTALL_DIR/runtime"

mkdir -p "$APP_DIR" "$DATA_DIR" "$CHAIN_BIN_DIR"
CHAIN_INSTALL_DIR="$(cd "$CHAIN_INSTALL_DIR" && pwd)"
CHAIN_BIN_DIR="$(cd "$CHAIN_BIN_DIR" && pwd)"
APP_DIR="$CHAIN_INSTALL_DIR/app"
DATA_DIR="$CHAIN_INSTALL_DIR/data"
RUNTIME_DIR="$CHAIN_INSTALL_DIR/runtime"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/mi-chain-install.XXXXXX")"

# --- Paso 1: Detectar o instalar Node.js >= 20 ---
NODE_BIN=""
if command -v node >/dev/null 2>&1; then
  sys_node="$(command -v node)"
  sys_major="$(node_major_of "$sys_node")"
  if [ "$sys_major" -ge 20 ]; then
    NODE_BIN="$sys_node"
    printf '%s\n' "[OK] Node.js v${sys_major}+ detectado en el sistema: $NODE_BIN"
  else
    printf '%s\n' "[INFO] Node.js encontrado ($sys_node) es menor a v20 (major=$sys_major)."
  fi
fi

if [ -z "$NODE_BIN" ]; then
  portable_node="$RUNTIME_DIR/node/bin/node"
  if [ "$(node_major_of "$portable_node")" -ge 20 ]; then
    NODE_BIN="$portable_node"
    printf '%s\n' "[OK] Node.js portable existente detectado: $NODE_BIN"
  fi
fi

if [ -z "$NODE_BIN" ]; then
  if [ "$SKIP_NODE_FLAG" -eq 1 ]; then
    die "No se encontro Node.js >= 20 y se especifico CHAIN_SKIP_NODE_DOWNLOAD=1."
  fi
  install_portable_node
fi

NODE_VER_DISPLAY="$("$NODE_BIN" -v 2>/dev/null || printf 'desconocida')"

# --- Paso 2: Descargar estrictamente los 10 archivos en app/ (sin tocar data/) ---
stage_app="$TMP_ROOT/app"
mkdir -p "$stage_app"

https_only_base=1
if [ "$BASE_SCHEME" = "http" ]; then
  https_only_base=0
fi

printf '%s\n' "[INFO] Descargando archivos desde $CHAIN_BASE_URL..."
FILES="wallet.js storage.js blockchain.js p2p.js onion.js tunnel.js dns.js discovery.js index.js package.json"
for fname in $FILES; do
  download_file "$CHAIN_BASE_URL/$fname" "$stage_app/$fname" "$https_only_base"
  if [ ! -s "$stage_app/$fname" ]; then
    die "El archivo descargado $fname esta vacio o no se pudo guardar."
  fi
done

if [ -x "$CHAIN_BIN_DIR/chain-servicio" ] && [ "$NO_START_FLAG" -eq 0 ]; then
  printf '%s\n' '[INFO] Deteniendo nodo anterior para aplicar la actualizacion...'
  "$CHAIN_BIN_DIR/chain-servicio" stop >/dev/null 2>&1 || true
fi

for fname in $FILES; do
  cp -f "$stage_app/$fname" "$APP_DIR/$fname"
done
printf '%s\n' '[OK] Los 10 archivos de la aplicacion fueron instalados en app/ (datos en data/ preservados).'

# --- Paso 3: Crear lanzadores ejecutables y servicio en CHAIN_BIN_DIR ---
API_URL="http://127.0.0.1:$CHAIN_API_PORT"
INDEX_JS="$APP_DIR/index.js"
SERVICE_CMD="$CHAIN_BIN_DIR/chain-servicio"

set -- "$NODE_BIN" "$INDEX_JS" nodo --data-dir "$DATA_DIR" --port "$CHAIN_PORT" --api-port "$CHAIN_API_PORT" --block-interval-ms 1200000 --profile "$CHAIN_PROFILE" --hybrid-mode "$CHAIN_HYBRID_MODE"
if [ "$LOCAL_FLAG" -eq 1 ]; then
  set -- "$@" --local
fi
if [ -n "$CHAIN_REGION" ]; then
  set -- "$@" --region "$CHAIN_REGION"
fi
if [ -n "$CHAIN_BOOTSTRAP" ]; then
  set -- "$@" --bootstrap "$CHAIN_BOOTSTRAP"
fi
if [ "$AUTO_MINE_FLAG" -eq 1 ]; then
  set -- "$@" --mine-loop --mine-interval-ms 1200000
fi
write_launcher "$CHAIN_BIN_DIR/chain-nodo" "$@"

write_launcher "$CHAIN_BIN_DIR/chain-privada" "$NODE_BIN" "$INDEX_JS" privada --data-dir "$DATA_DIR"
write_launcher "$CHAIN_BIN_DIR/chain-publica" "$NODE_BIN" "$INDEX_JS" publica --data-dir "$DATA_DIR" --api "$API_URL"
write_launcher "$CHAIN_BIN_DIR/chain-minar" "$NODE_BIN" "$INDEX_JS" minar --data-dir "$DATA_DIR" --api "$API_URL"
write_service_ctl "$SERVICE_CMD"
write_launcher "$CHAIN_BIN_DIR/chain-menu" "$NODE_BIN" "$INDEX_JS" menu --data-dir "$DATA_DIR" --api "$API_URL" --service-cmd "$SERVICE_CMD"

printf '%s\n' "[OK] Comandos y servicio creados en: $CHAIN_BIN_DIR"

# --- Paso 4: Inicializar/mostrar wallet publica (NUNCA mostrar clave privada) ---
printf '\n%s\n' '[INFO] Inicializando wallet local (solo se mostraran datos publicos)...'
"$NODE_BIN" "$INDEX_JS" publica --data-dir "$DATA_DIR" --api "$API_URL"

# --- Paso 5: Configurar inicio automatico (solo nivel de usuario) ---
if [ -n "$CHAIN_ENABLE_SERVICE" ]; then
  if is_enabled "$CHAIN_ENABLE_SERVICE"; then
    "$SERVICE_CMD" enable
  fi
elif [ "$NO_START_FLAG" -eq 0 ] && [ -t 0 ]; then
  printf '%s' 'Activar inicio automatico al encender tu equipo? [S/n]: '
  IFS= read -r svc_ans || svc_ans=""
  case "$svc_ans" in
    ''|s|S|si|SI|y|Y|yes|YES) "$SERVICE_CMD" enable ;;
  esac
fi

# --- Resumen en espanol ---
mine_desc="DESACTIVADO (CHAIN_AUTO_MINE=0)"
if [ "$AUTO_MINE_FLAG" -eq 1 ]; then
  mine_desc="ACTIVO (2 tokens cada 20 min, auto-reconexion)"
fi

printf '\n%s\n' '===================================================================='
printf '%s\n'   '  INSTALACION COMPLETADA'
printf '%s\n'   '===================================================================='
printf '%s\n'   "  Carpeta instalada : $CHAIN_INSTALL_DIR"
printf '%s\n'   "  Datos persistidos : $DATA_DIR"
printf '%s\n'   "  Comandos en       : $CHAIN_BIN_DIR"
printf '%s\n'   "  Node.js usado     : $NODE_VER_DISPLAY ($NODE_BIN)"
printf '%s\n'   "  Perfil / Modo     : $CHAIN_PROFILE / $CHAIN_HYBRID_MODE"
printf '%s\n'   "  Auto-minado       : $mine_desc"
printf '%s\n'   "  Directorio web    : $API_URL/ (solo en tu equipo, NO expuesto a Internet)"
printf '\n%s\n' '  Comandos listos para usar:'
printf '%s\n'   '    chain-menu     -> Abre el menu interactivo (1/2/3/4/5/0)'
printf '%s\n'   '    chain-privada  -> Muestra tu clave privada local (NO la compartas nunca)'
printf '%s\n'   '    chain-publica  -> Muestra tu clave publica, wallet, nodeId y enlaces .chain'
printf '%s\n'   '                      (web publica: chain-publica mi-web.chain'
printf '%s\n'   '                       o chain-publica mi-web.chain --file mi-pagina.html)'
printf '%s\n'   '    chain-minar    -> Inicia y muestra el minado en vivo en la terminal'
printf '%s\n'   '    chain-servicio -> Controla el nodo en segundo plano (enable/disable/start/stop/status)'
printf '%s\n'   '    chain-nodo     -> Inicia tu nodo en primer plano (logs visibles en consola)'

case ":$PATH:" in
  *":$CHAIN_BIN_DIR:"*) ;;
  *)
    printf '\n%s\n' "  Nota: Agrega $CHAIN_BIN_DIR a tu PATH para invocar los comandos directamente:"
    printf '%s\n'   "    export PATH=\"$CHAIN_BIN_DIR:\$PATH\""
    ;;
esac
printf '%s\n' '===================================================================='

if [ "$NO_START_FLAG" -eq 0 ]; then
  printf '\n%s\n' '[INFO] Iniciando nodo en segundo plano...'
  "$SERVICE_CMD" start
  if [ "$NO_MENU_FLAG" -eq 0 ] && [ -t 0 ]; then
    printf '\n'
    exec "$CHAIN_BIN_DIR/chain-menu"
  elif [ "$NO_MENU_FLAG" -eq 0 ]; then
    printf '\n%s\n' "Para abrir el menu interactivo (1/2/3/4/0), ejecuta: $CHAIN_BIN_DIR/chain-menu"
  fi
fi
