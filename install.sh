#!/usr/bin/env bash
set -Eeuo pipefail

SERVICE_NAME="sublinkx-relay-agent"
INSTALL_BIN="/usr/sbin/sublinkx-relay-agent"
CONFIG_DIR="/etc/sublinkx-agent"
CONFIG_FILE="${CONFIG_DIR}/agent.toml"
TOKEN_FILE="${CONFIG_DIR}/token"
STATE_DIR="/var/lib/sublinkx-agent"
BACKUP_DIR="${STATE_DIR}/backups"
INSTALL_STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
HAPROXY_BIN=""
MAIN_CONFIG="/etc/haproxy/haproxy.cfg"
MANAGED_CONFIG="/etc/haproxy/sublinkx/relay.cfg"
HAPROXY_SERVICE="haproxy"
SERVICE_MANAGER="auto"
ALLOW_HTTP=0
INSTALL_AGENT=0
AGENT_BINARY_SOURCE="prebuilt"
REPO_URL="https://github.com/picdupe/SubLinkX-Relay-Agent/archive/refs/heads/main.tar.gz"
SOURCE_INSTALL_DIR="/usr/local/src/sublinkx-relay-agent"
ORIGINAL_ARGS=("$@")

usage() {
  cat <<'EOF'
Usage: bash install.sh [options]

Install HAProxy, Rust build tools, and the sra management command. Agent setup
is started later from the sra menu. Use --install-agent only from that menu.

Remote install:
  # Run directly when logged in as root (common on Alpine):
  curl -fsSL https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | bash
  wget -qO- https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | bash
  # Non-root account with sudo installed:
  curl -fsSL https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | sudo bash
  wget -qO- https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | sudo bash

Options:
  --allow-http             Permit plain HTTP for isolated development networks only
  --binary-source MODE     Agent binary source: compile or prebuilt
  --manager auto|systemd|openrc
  --haproxy-bin PATH
  --main-config PATH
  --managed-config PATH
  --haproxy-service NAME
  --install-agent          Internal: configure and start the Agent
  -h, --help
EOF
}

fail() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

validate_path() {
  [[ "$2" =~ ^[A-Za-z0-9/._-]+$ ]] || fail "$1 contains unsupported characters: $2"
}

validate_service_name() {
  [[ "$1" =~ ^[A-Za-z0-9@_.-]+$ ]] || fail "invalid HAProxy service name: $1"
}

install_missing_dependencies() {
  local need_haproxy=0
  local need_cargo=0
  local need_compiler=0
  local need_ca_certificates=0
  local need_semanage=0
  local need_selinux_core=0
  local selinux_mode=""
  local distro_id=""
  local distro_like=""
  local -a packages=()

  if [[ -n "$HAPROXY_BIN" ]]; then
    [[ -x "$HAPROXY_BIN" ]] || need_haproxy=1
  else
    command -v haproxy >/dev/null 2>&1 || need_haproxy=1
  fi
  if [[ "$AGENT_BINARY_SOURCE" == "compile" ]] && { ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; }; then
    need_cargo=1
  fi
  if [[ "$AGENT_BINARY_SOURCE" == "compile" ]]; then
    command -v cc >/dev/null 2>&1 || need_compiler=1
  fi
  if ! command -v update-ca-trust >/dev/null 2>&1 && ! command -v update-ca-certificates >/dev/null 2>&1; then
    need_ca_certificates=1
  fi
  if command -v getenforce >/dev/null 2>&1; then
    selinux_mode="$(getenforce 2>/dev/null || true)"
    if [[ "$selinux_mode" == "Enforcing" ]]; then
      command -v semanage >/dev/null 2>&1 || need_semanage=1
      command -v setsebool >/dev/null 2>&1 || need_selinux_core=1
    fi
  fi
  ((need_haproxy || need_cargo || need_compiler || need_ca_certificates || need_semanage || need_selinux_core)) || return 0

  [[ -r /etc/os-release ]] || fail "cannot identify Linux distribution: /etc/os-release is missing"
  # shellcheck disable=SC1091
  . /etc/os-release
  distro_id="${ID:-}"
  distro_like="${ID_LIKE:-}"

  case "${distro_id} ${distro_like}" in
    *fedora*|*rhel*|*centos*|*rocky*|*almalinux*)
      local package_manager=""
      if command -v dnf >/dev/null 2>&1; then
        package_manager="dnf"
      elif command -v yum >/dev/null 2>&1; then
        package_manager="yum"
      else
        fail "Fedora/RHEL family detected, but neither dnf nor yum is available"
      fi
      ((need_haproxy)) && packages+=(haproxy)
      ((need_cargo)) && packages+=(rust cargo)
      ((need_compiler)) && packages+=(gcc)
      ((need_ca_certificates)) && packages+=(ca-certificates)
      ((need_semanage)) && packages+=(policycoreutils-python-utils)
      ((need_selinux_core)) && packages+=(policycoreutils)
      printf 'Detected %s; installing missing packages with %s: %s\n' "$distro_id" "$package_manager" "${packages[*]}"
      "$package_manager" install -y "${packages[@]}"
      ;;
    *debian*|*ubuntu*)
      ((need_haproxy)) && packages+=(haproxy)
      ((need_cargo)) && packages+=(rustc cargo)
      ((need_compiler)) && packages+=(build-essential)
      ((need_ca_certificates)) && packages+=(ca-certificates)
      ((need_semanage)) && packages+=(policycoreutils-python-utils)
      ((need_selinux_core)) && packages+=(policycoreutils)
      printf 'Detected %s; installing missing packages with apt-get: %s\n' "$distro_id" "${packages[*]}"
      apt-get update
      DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}"
      ;;
    *alpine*)
      ((need_haproxy)) && packages+=(haproxy)
      ((need_cargo)) && packages+=(rust cargo)
      ((need_compiler)) && packages+=(build-base)
      ((need_ca_certificates)) && packages+=(ca-certificates)
      printf 'Detected %s; installing missing packages with apk: %s\n' "$distro_id" "${packages[*]}"
      apk add --no-cache "${packages[@]}"
      ;;
    *opensuse*|*suse*)
      command -v zypper >/dev/null 2>&1 || fail "openSUSE/SUSE detected, but zypper is not available"
      ((need_haproxy)) && packages+=(haproxy)
      ((need_cargo)) && packages+=(rust cargo)
      ((need_compiler)) && packages+=(gcc)
      ((need_ca_certificates)) && packages+=(ca-certificates)
      printf 'Detected %s; installing missing packages with zypper: %s\n' "$distro_id" "${packages[*]}"
      zypper --non-interactive install --no-recommends "${packages[@]}"
      ;;
    *arch*|*manjaro*)
      command -v pacman >/dev/null 2>&1 || fail "Arch Linux family detected, but pacman is not available"
      ((need_haproxy)) && packages+=(haproxy)
      ((need_cargo)) && packages+=(rust)
      ((need_compiler)) && packages+=(base-devel)
      ((need_ca_certificates)) && packages+=(ca-certificates)
      printf 'Detected %s; installing missing packages with pacman: %s\n' "$distro_id" "${packages[*]}"
      pacman -S --needed --noconfirm "${packages[@]}"
      ;;
    *gentoo*)
      command -v emerge >/dev/null 2>&1 || fail "Gentoo detected, but emerge is not available"
      ((need_haproxy)) && packages+=(net-proxy/haproxy)
      ((need_cargo)) && packages+=(dev-lang/rust)
      ((need_compiler)) && packages+=(sys-devel/gcc)
      ((need_ca_certificates)) && packages+=(app-misc/ca-certificates)
      printf 'Detected %s; installing missing packages with emerge: %s\n' "$distro_id" "${packages[*]}"
      emerge --noreplace "${packages[@]}"
      ;;
    *)
      fail "unsupported distribution for automatic dependency installation (ID=$distro_id ID_LIKE=$distro_like); install HAProxy and required runtime tools manually"
      ;;
  esac
}

configure_selinux() {
  local mode=""
  command -v getenforce >/dev/null 2>&1 || return 0
  mode="$(getenforce 2>/dev/null || true)"
  [[ "$mode" == "Enforcing" ]] || return 0

  command -v setsebool >/dev/null 2>&1 || fail "SELinux is enforcing but setsebool is unavailable; install the SELinux policy tools"
  command -v semanage >/dev/null 2>&1 || fail "SELinux is enforcing but semanage is unavailable; install policycoreutils-python-utils"
  setsebool -P haproxy_connect_any on || fail "could not enable SELinux haproxy_connect_any; HAProxy will be unable to connect to relay backends"
  printf 'SELinux: enabled HAProxy backend connections. Relay listener ports will be authorized as relay routes are applied.\n'
}

backup_if_present() {
  local source="$1"
  if [[ -f "$source" ]]; then
    cp -p "$source" "${BACKUP_DIR}/$(basename "$source").${INSTALL_STAMP}.bak"
    chmod 0600 "${BACKUP_DIR}/$(basename "$source").${INSTALL_STAMP}.bak"
  fi
}

while (($#)); do
  case "$1" in
    --manager)
      (($# >= 2)) || fail "--manager requires a value"
      SERVICE_MANAGER="$2"
      shift 2
      ;;
    --haproxy-bin)
      (($# >= 2)) || fail "--haproxy-bin requires a path"
      HAPROXY_BIN="$2"
      shift 2
      ;;
    --main-config)
      (($# >= 2)) || fail "--main-config requires a path"
      MAIN_CONFIG="$2"
      shift 2
      ;;
    --managed-config)
      (($# >= 2)) || fail "--managed-config requires a path"
      MANAGED_CONFIG="$2"
      shift 2
      ;;
    --haproxy-service)
      (($# >= 2)) || fail "--haproxy-service requires a value"
      HAPROXY_SERVICE="$2"
      shift 2
      ;;
    --allow-http)
      ALLOW_HTTP=1
      shift
      ;;
    --install-agent)
      INSTALL_AGENT=1
      shift
      ;;
    --binary-source)
      (($# >= 2)) || fail "--binary-source requires compile or prebuilt"
      case "$2" in
        compile|prebuilt) AGENT_BINARY_SOURCE="$2" ;;
        *) fail "--binary-source must be compile or prebuilt" ;;
      esac
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      fail "unknown option: $1 (see --help)"
      ;;
  esac
done

[[ "$(uname -s)" == "Linux" ]] || fail "this installer supports Linux only"
[[ "${EUID}" -eq 0 ]] || fail "run as root: bash install.sh (or sudo bash install.sh when sudo is installed)"

# A curl|bash invocation has no source tree beside the script. Fetch a persistent
# checkout so sra can install/update the Agent later without relying on a temp dir.
SCRIPT_SOURCE="${BASH_SOURCE[0]:-$0}"
SCRIPT_SOURCE_DIR="$(cd "$(dirname "$SCRIPT_SOURCE")" && pwd)"
if [[ ! -f "${SCRIPT_SOURCE_DIR}/Cargo.toml" || ! -f "${SCRIPT_SOURCE_DIR}/sra" ]]; then
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || fail "curl or wget is required to download the Relay Agent source"
  command -v tar >/dev/null 2>&1 || fail "tar is required to extract the Relay Agent source"
  install -d -m 0755 "$(dirname "$SOURCE_INSTALL_DIR")"
  staging="$(mktemp -d "${SOURCE_INSTALL_DIR}.download.XXXXXX")"
  archive="$(mktemp "${SOURCE_INSTALL_DIR}.archive.XXXXXX")"
  trap 'rm -rf -- "$staging"; rm -f -- "$archive"' EXIT
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 "$REPO_URL" -o "$archive"
  else
    wget -O "$archive" "$REPO_URL"
  fi
  tar -xzf "$archive" --strip-components=1 -C "$staging"
  [[ -f "$staging/Cargo.toml" && -f "$staging/src/main.rs" && -f "$staging/sra" && \
    -f "$staging/packaging/systemd/sublinkx-relay-agent.service" && \
    -f "$staging/packaging/openrc/sublinkx-relay-agent" ]] || fail "downloaded repository archive is incomplete"
  if [[ -d "$SOURCE_INSTALL_DIR" ]]; then
    mv -- "$SOURCE_INSTALL_DIR" "${SOURCE_INSTALL_DIR}.backup.${INSTALL_STAMP}.$$"
  fi
  mv -- "$staging" "$SOURCE_INSTALL_DIR"
  rm -f -- "$archive"
  trap - EXIT
  exec bash "${SOURCE_INSTALL_DIR}/install.sh" "${ORIGINAL_ARGS[@]}"
fi

install_missing_dependencies
install -d -m 0755 /usr/local/bin
install -m 0755 "${SCRIPT_SOURCE_DIR}/sra" /usr/local/bin/sra
install -d -m 0750 "$CONFIG_DIR"
printf '%s\n' "$SCRIPT_SOURCE_DIR" > "${CONFIG_DIR}/source_dir"
chmod 0644 "${CONFIG_DIR}/source_dir"

if (( ! INSTALL_AGENT )); then
  printf '\nEnvironment and sra management menu installed.\n'
  printf 'Run sra to install and manage the remote Relay Agent.\n'
  exit 0
fi

configure_selinux
if [[ -z "$HAPROXY_BIN" ]]; then
  HAPROXY_BIN="$(command -v haproxy 2>/dev/null || true)"
  [[ -n "$HAPROXY_BIN" ]] || HAPROXY_BIN="/usr/sbin/haproxy"
fi

case "$SERVICE_MANAGER" in
  auto)
    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
      SERVICE_MANAGER="systemd"
    elif [[ -d /run/openrc ]] || command -v rc-service >/dev/null 2>&1; then
      SERVICE_MANAGER="openrc"
    else
      fail "could not detect systemd or OpenRC"
    fi
    ;;
  systemd|openrc) ;;
  *) fail "--manager must be auto, systemd, or openrc" ;;
esac

validate_path "HAProxy binary path" "$HAPROXY_BIN"
validate_path "HAProxy main config path" "$MAIN_CONFIG"
validate_path "managed config path" "$MANAGED_CONFIG"
validate_service_name "$HAPROXY_SERVICE"
if [[ ! -x "$HAPROXY_BIN" ]]; then
  fail "HAProxy binary is not executable: $HAPROXY_BIN (install HAProxy or pass --haproxy-bin PATH)"
fi
[[ -f "$MAIN_CONFIG" ]] || fail "HAProxy main config was not found: $MAIN_CONFIG"

if [[ -t 0 ]]; then
  if ((ALLOW_HTTP)); then
    read -r -p "SublinkX management URL (https:// or development-only http://): " SERVER_URL
  else
    read -r -p "SublinkX management HTTPS URL: " SERVER_URL
  fi
  read -r -s -p "One-time Agent token: " AGENT_TOKEN
  printf '\n'
elif [[ -r /dev/tty && -t /dev/tty ]]; then
  if ((ALLOW_HTTP)); then
    read -r -p "SublinkX management URL (https:// or development-only http://): " SERVER_URL </dev/tty
  else
    read -r -p "SublinkX management HTTPS URL: " SERVER_URL </dev/tty
  fi
  read -r -s -p "One-time Agent token: " AGENT_TOKEN </dev/tty
  printf '\n'
else
  fail "an interactive terminal is required to enter the Agent token securely"
fi

if ((ALLOW_HTTP)); then
  [[ "$SERVER_URL" == https://* || "$SERVER_URL" == http://* ]] || fail "the management URL must start with https:// or http://"
else
  [[ "$SERVER_URL" == https://* ]] || fail "the management URL must start with https:// (use --allow-http only for isolated development)"
fi
[[ "$SERVER_URL" != *'"'* && "$SERVER_URL" != *'\'* && "$SERVER_URL" != *$'\n'* ]] || fail "the management URL contains unsupported characters"
if [[ "$SERVER_URL" == http://* ]] && ((!ALLOW_HTTP)); then
  fail "plain HTTP requires the explicit --allow-http option"
fi
if [[ "$SERVER_URL" == http://* ]]; then
  printf 'WARNING: HTTP sends the Agent token without TLS encryption; use only on an isolated trusted development network.\n' >&2
fi
[[ ${#AGENT_TOKEN} -ge 32 ]] || fail "the Agent token is missing or too short"

cd "$(dirname "${BASH_SOURCE[0]}")"
if [[ "$AGENT_BINARY_SOURCE" == "compile" ]]; then
  printf 'Building SublinkX Relay Agent on this server...\n'
  cargo build --release
  AGENT_BUILD="$(pwd)/target/release/sublinkx-relay-agent"
  [[ -x "$AGENT_BUILD" ]] || fail "Agent build did not produce $AGENT_BUILD"
else
  case "$(uname -m)" in
    x86_64|amd64) PREBUILT_ASSET="sublinkx-relay-agent-linux-x86_64-musl" ;;
    aarch64|arm64) PREBUILT_ASSET="sublinkx-relay-agent-linux-aarch64-musl" ;;
    *) fail "no prebuilt Agent is available for $(uname -m); choose compile or use a supported architecture" ;;
  esac
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || fail "curl or wget is required to download the prebuilt Agent"
  command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is required to verify the prebuilt Agent"
  AGENT_DOWNLOAD_DIR="$(mktemp -d)"
  trap 'rm -rf -- "$AGENT_DOWNLOAD_DIR"' EXIT
  AGENT_BUILD="${AGENT_DOWNLOAD_DIR}/${PREBUILT_ASSET}"
  RELEASE_URL="https://github.com/picdupe/SubLinkX-Relay-Agent/releases/latest/download"
  for download_item in "$PREBUILT_ASSET" "${PREBUILT_ASSET}.sha256"; do
    if command -v curl >/dev/null 2>&1; then
      curl -fL --retry 3 "${RELEASE_URL}/${download_item}" -o "${AGENT_DOWNLOAD_DIR}/${download_item}"
    else
      wget -O "${AGENT_DOWNLOAD_DIR}/${download_item}" "${RELEASE_URL}/${download_item}"
    fi
  done
  expected_checksum="$(awk 'NR == 1 {print $1}' "${AGENT_DOWNLOAD_DIR}/${PREBUILT_ASSET}.sha256")"
  actual_checksum="$(sha256sum "$AGENT_BUILD" | awk '{print $1}')"
  [[ -n "$expected_checksum" && "$actual_checksum" == "$expected_checksum" ]] || fail "prebuilt Agent checksum verification failed"
  chmod 0755 "$AGENT_BUILD"
  printf 'Downloaded and verified prebuilt SublinkX Relay Agent.\n'
fi

case "$SERVICE_MANAGER" in
  systemd)
    command -v systemctl >/dev/null 2>&1 || fail "systemctl was not found"
    if systemctl is-active --quiet "$SERVICE_NAME"; then
      systemctl stop "$SERVICE_NAME"
    fi
    install -D -m 0755 "$AGENT_BUILD" "$INSTALL_BIN"
    install -d -m 0750 "$CONFIG_DIR" "$STATE_DIR" "$BACKUP_DIR"
    backup_if_present "/etc/systemd/system/${SERVICE_NAME}.service"
    install -m 0644 packaging/systemd/sublinkx-relay-agent.service \
      "/etc/systemd/system/${SERVICE_NAME}.service"
    ;;
  openrc)
    command -v rc-service >/dev/null 2>&1 || fail "rc-service was not found"
    if rc-service "$SERVICE_NAME" status >/dev/null 2>&1; then
      rc-service "$SERVICE_NAME" stop
    fi
    install -D -m 0755 "$AGENT_BUILD" "$INSTALL_BIN"
    install -d -m 0750 "$CONFIG_DIR" "$STATE_DIR" "$BACKUP_DIR"
    backup_if_present "/etc/init.d/${SERVICE_NAME}"
    install -m 0755 packaging/openrc/sublinkx-relay-agent \
      "/etc/init.d/${SERVICE_NAME}"
    install -d -m 0755 /var/log
    ;;
esac

umask 077
backup_if_present "$CONFIG_FILE"
printf '%s\n' "$AGENT_TOKEN" > "$TOKEN_FILE"
chmod 0600 "$TOKEN_FILE"
unset AGENT_TOKEN

cat > "$CONFIG_FILE" <<EOF
[agent]
server_url = "$SERVER_URL"
allow_insecure_http = $([[ "$SERVER_URL" == http://* ]] && printf true || printf false)
token_file = "$TOKEN_FILE"
heartbeat_interval = 30
poll_timeout = 10

[haproxy]
binary = "$HAPROXY_BIN"
main_config = "$MAIN_CONFIG"
managed_config = "$MANAGED_CONFIG"
service_name = "$HAPROXY_SERVICE"

[system]
service_manager = "$SERVICE_MANAGER"
state_file = "$STATE_DIR/state.json"
backup_dir = "$BACKUP_DIR"
EOF
chmod 0640 "$CONFIG_FILE"

SOURCE_DIR="$SCRIPT_SOURCE_DIR"

case "$SERVICE_MANAGER" in
  systemd)
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME"
    systemctl start "$SERVICE_NAME"
    sleep 6
    active_state="$(systemctl show -p ActiveState --value "$SERVICE_NAME" 2>/dev/null || true)"
    restart_count="$(systemctl show -p NRestarts --value "$SERVICE_NAME" 2>/dev/null || printf '0')"
    if [[ "$active_state" != "active" || ! "$restart_count" =~ ^[0-9]+$ || "$restart_count" -gt 0 ]]; then
      if command -v journalctl >/dev/null 2>&1; then
        journalctl -u "$SERVICE_NAME" -n 40 --no-pager >&2 || true
      fi
      fail "Relay Agent did not remain healthy after startup (ActiveState=$active_state, restarts=$restart_count)"
    fi
    systemctl --no-pager --full status "$SERVICE_NAME"
    ;;
  openrc)
    rc-update add "$SERVICE_NAME" default
    rc-service "$SERVICE_NAME" start
    sleep 2
    if ! rc-service "$SERVICE_NAME" status; then
      if [[ -f /var/log/sublinkx-relay-agent.log ]]; then
        tail -n 40 /var/log/sublinkx-relay-agent.log >&2 || true
      fi
      fail "Relay Agent did not remain healthy after startup"
    fi
    rc-service "$SERVICE_NAME" status
    ;;
esac

cat <<EOF

Relay Agent installed and started.
Config: $CONFIG_FILE
Token:  $TOKEN_FILE (mode 0600)
Manager: $SERVICE_MANAGER

The Agent will validate HAProxy and attempt to configure its service to load:
  $MANAGED_CONFIG
The Agent will detect and update an active host firewall for enabled relay ports.
It will not install or enable a firewall, and cloud security groups remain user-managed.
Check the SublinkX relay server page for the Agent heartbeat and applied state.
EOF
