#!/usr/bin/env bash
set -Eeuo pipefail

AGENT_SERVICE="sublinkx-relay-agent"
AGENT_BIN="/usr/sbin/sublinkx-relay-agent"
CONFIG_DIR="/etc/sublinkx-agent"
CONFIG_FILE="${CONFIG_DIR}/agent.toml"
SOURCE_DIR_FILE="${CONFIG_DIR}/source_dir"
STATE_DIR="/var/lib/sublinkx-agent"
BACKUP_DIR="${STATE_DIR}/backups"
SERVICE_MANAGER="auto"
SOURCE_DIR=""
MENU_ACTIVE=0
REPOSITORY_ARCHIVE="https://github.com/picdupe/SubLinkX-Relay-Agent/archive/refs/heads/main.tar.gz"

error() { printf 'Error: %s\n' "$*" >&2; }

config_value() {
  local key="$1"
  [[ -r "$CONFIG_FILE" ]] || return 0
  awk -F'"' -v key="$key" '$0 ~ "^[[:space:]]*" key "[[:space:]]*=" { print $2; exit }' "$CONFIG_FILE"
}

detect_manager() {
  SERVICE_MANAGER="$(config_value service_manager)"
  case "${SERVICE_MANAGER:-auto}" in
    systemd|openrc) ;;
    auto|"")
      if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        SERVICE_MANAGER="systemd"
      elif { [[ -d /run/openrc ]] || command -v rc-service >/dev/null 2>&1; } && command -v rc-service >/dev/null 2>&1; then
        SERVICE_MANAGER="openrc"
      else
        error "systemd or OpenRC was not detected"
        return 1
      fi
      ;;
    *) error "unsupported service manager: $SERVICE_MANAGER"; return 1 ;;
  esac
}

load_source_dir() {
  if [[ -r "$SOURCE_DIR_FILE" ]]; then
    IFS= read -r SOURCE_DIR < "$SOURCE_DIR_FILE" || true
  fi
  if [[ -z "$SOURCE_DIR" || ! -d "$SOURCE_DIR" ]]; then
    error "Agent source directory is unavailable; reinstall from the SubLinkX-Relay-Agent directory"
    return 1
  fi
}

refresh_source() {
  load_source_dir || return 1
  command -v tar >/dev/null 2>&1 || { error "tar is required to update Agent source"; return 1; }
  command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || {
    error "curl or wget is required to update Agent source"
    return 1
  }
  local staging archive backup old_backup
  # Reclaim disk space before downloading anything. A failed compile can leave
  # a partial target tree in either the active source or a retained backup.
  for old_backup in "$SOURCE_DIR" "${SOURCE_DIR}".backup.*; do
    [[ -d "$old_backup/target" ]] || continue
    rm -rf -- "$old_backup/target" || { error "could not remove stale build output: $old_backup/target"; return 1; }
  done
  staging="$(mktemp -d "${SOURCE_DIR}.download.XXXXXX")" || return 1
  archive="$(mktemp "${SOURCE_DIR}.archive.XXXXXX")" || { rmdir "$staging"; return 1; }
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 3 "$REPOSITORY_ARCHIVE" -o "$archive" || {
      rm -rf -- "$staging"; rm -f -- "$archive"; return 1;
    }
  else
    wget -O "$archive" "$REPOSITORY_ARCHIVE" || {
      rm -rf -- "$staging"; rm -f -- "$archive"; return 1;
    }
  fi
  if ! tar -xzf "$archive" --strip-components=1 -C "$staging" ||
    [[ ! -f "$staging/Cargo.toml" || ! -f "$staging/src/main.rs" ||
      ! -f "$staging/install.sh" || ! -f "$staging/sra" ||
      ! -f "$staging/packaging/systemd/sublinkx-relay-agent.service" ||
      ! -f "$staging/packaging/openrc/sublinkx-relay-agent" ]]; then
    rm -rf -- "$staging"; rm -f -- "$archive"
    error "downloaded repository archive is incomplete"
    return 1
  fi
  rm -f -- "$archive"
  backup="${SOURCE_DIR}.backup.$(date -u +%Y%m%dT%H%M%SZ).$$"
  mv -- "$SOURCE_DIR" "$backup" || { rm -rf -- "$staging"; return 1; }
  if ! mv -- "$staging" "$SOURCE_DIR"; then
    mv -- "$backup" "$SOURCE_DIR" || true
    rm -rf -- "$staging"
    error "could not install downloaded Agent source; previous source was restored"
    return 1
  fi
  printf 'Updated Agent source from GitHub. Previous source backup: %s\n' "$backup"
}

choose_binary_source() {
  local choice
  printf '\nAgent installation method:\n'
  printf '  1. Compile on this server (requires disk space and Rust build tools)\n'
  printf '  2. Download a prebuilt Agent (recommended for small disks)\n'
  read -r -p 'Choose [1-2, default 2]: ' choice
  case "$choice" in
    1) BINARY_SOURCE="compile" ;;
    ''|2) BINARY_SOURCE="prebuilt" ;;
    *) error "choose 1 or 2"; return 1 ;;
  esac
}

service_status() {
  case "$SERVICE_MANAGER" in
    systemd) systemctl --no-pager --full status "$AGENT_SERVICE" ;;
    openrc) rc-service "$AGENT_SERVICE" status ;;
  esac
}

service_start() {
  case "$SERVICE_MANAGER" in
    systemd) systemctl start "$AGENT_SERVICE" ;;
    openrc) rc-service "$AGENT_SERVICE" start ;;
  esac
}

service_stop() {
  case "$SERVICE_MANAGER" in
    systemd) systemctl stop "$AGENT_SERVICE" ;;
    openrc) rc-service "$AGENT_SERVICE" stop ;;
  esac
}

service_restart() {
  case "$SERVICE_MANAGER" in
    systemd)
      systemctl reset-failed "$AGENT_SERVICE" >/dev/null 2>&1 || true
      systemctl restart "$AGENT_SERVICE"
      ;;
    openrc) rc-service "$AGENT_SERVICE" restart ;;
  esac
  if [[ "$SERVICE_MANAGER" == "systemd" ]]; then sleep 6; else sleep 2; fi
  case "$SERVICE_MANAGER" in
    systemd)
      local active_state restart_count
      active_state="$(systemctl show -p ActiveState --value "$AGENT_SERVICE" 2>/dev/null || true)"
      restart_count="$(systemctl show -p NRestarts --value "$AGENT_SERVICE" 2>/dev/null || printf '0')"
      [[ "$active_state" == "active" && "$restart_count" =~ ^[0-9]+$ && "$restart_count" -eq 0 ]] || {
        service_status || true
        return 1
      }
      ;;
    openrc) rc-service "$AGENT_SERVICE" status ;;
  esac
}

update_token() {
  local token_file temporary new_token
  token_file="$(config_value token_file)"
  token_file="${token_file:-${CONFIG_DIR}/token}"
  [[ "$token_file" == /* ]] || { error "invalid token_file in Agent config"; return 1; }
  [[ -d "$(dirname "$token_file")" ]] || { error "token directory does not exist: $(dirname "$token_file")"; return 1; }
  read -r -s -p "Paste the newly rotated Agent token: " new_token
  printf '\n'
  [[ ${#new_token} -ge 32 ]] || { unset new_token; error "token is missing or too short"; return 1; }
  [[ "$new_token" =~ ^[A-Za-z0-9._-]+$ ]] || { unset new_token; error "token contains unsupported characters"; return 1; }
  umask 077
  temporary="$(mktemp "${token_file}.sra.XXXXXX")"
  printf '%s\n' "$new_token" > "$temporary"
  unset new_token
  chmod 0600 "$temporary"
  mv -f -- "$temporary" "$token_file"
  if service_restart; then
    printf 'Agent token updated and Agent is running.\n'
  else
    error "token file was updated, but Agent did not become healthy; inspect the Agent logs"
    return 1
  fi
}

view_settings() {
  if [[ ! -r "$CONFIG_FILE" ]]; then
    error "Agent is not installed"
    return 1
  fi
  printf '\nAgent configuration (token content is stored separately):\n'
  cat "$CONFIG_FILE"
}

show_logs() {
  case "$SERVICE_MANAGER" in
    systemd)
      command -v journalctl >/dev/null 2>&1 || { error "journalctl was not found"; return 1; }
      journalctl -u "$AGENT_SERVICE" -n 100 -f
      ;;
    openrc)
      [[ -f /var/log/sublinkx-relay-agent.log ]] || { error "Agent log file was not found"; return 1; }
      tail -n 100 -f /var/log/sublinkx-relay-agent.log
      ;;
  esac
}

update_agent() {
  choose_binary_source || return 1
  refresh_source || return 1
  load_source_dir || return 1
  local service_unit_target="" service_unit_backup="" service_unit_changed=0
  local download_dir="" candidate="" asset="" release_url="" expected_checksum="" actual_checksum="" download_item=""
  if [[ "$BINARY_SOURCE" == "compile" ]]; then
    command -v cargo >/dev/null 2>&1 || { error "Cargo is required; install Rust/Cargo or choose the prebuilt Agent"; return 1; }
    printf 'Building the Agent from %s ...\n' "$SOURCE_DIR"
    (cd "$SOURCE_DIR" && cargo build --release --locked) || return 1
    candidate="${SOURCE_DIR}/target/release/sublinkx-relay-agent"
  else
    case "$(uname -m)" in
      x86_64|amd64) asset="sublinkx-relay-agent-linux-x86_64-musl" ;;
      aarch64|arm64) asset="sublinkx-relay-agent-linux-aarch64-musl" ;;
      *) error "no prebuilt Agent is available for $(uname -m); choose compile or use a supported architecture"; return 1 ;;
    esac
    command -v sha256sum >/dev/null 2>&1 || { error "sha256sum is required to verify the downloaded Agent"; return 1; }
    download_dir="$(mktemp -d)" || return 1
    candidate="${download_dir}/${asset}"
    release_url="https://github.com/picdupe/SubLinkX-Relay-Agent/releases/latest/download"
    for download_item in "$asset" "${asset}.sha256"; do
      if command -v curl >/dev/null 2>&1; then
        curl -fL --retry 3 "${release_url}/${download_item}" -o "${download_dir}/${download_item}" || { rm -rf -- "$download_dir"; return 1; }
      elif command -v wget >/dev/null 2>&1; then
        wget -O "${download_dir}/${download_item}" "${release_url}/${download_item}" || { rm -rf -- "$download_dir"; return 1; }
      else
        rm -rf -- "$download_dir"
        error "curl or wget is required to download the prebuilt Agent"
        return 1
      fi
    done
    expected_checksum="$(awk 'NR == 1 {print $1}' "${download_dir}/${asset}.sha256")"
    actual_checksum="$(sha256sum "$candidate" | awk '{print $1}')"
    if [[ -z "$expected_checksum" || "$actual_checksum" != "$expected_checksum" ]]; then
      rm -rf -- "$download_dir"
      error "prebuilt Agent checksum verification failed"
      return 1
    fi
    chmod 0755 "$candidate"
    printf 'Downloaded and verified prebuilt Agent.\n'
  fi
  local backup="${BACKUP_DIR}/sublinkx-relay-agent.$(date -u +%Y%m%dT%H%M%SZ).bak"
  [[ -x "$candidate" ]] || { [[ -z "$download_dir" ]] || rm -rf -- "$download_dir"; error "Agent binary was not produced"; return 1; }
  install -d -m 0750 "$BACKUP_DIR"
  [[ ! -x "$AGENT_BIN" ]] || cp -p "$AGENT_BIN" "$backup"
  case "$SERVICE_MANAGER" in
    systemd)
      local unit_source="${SOURCE_DIR}/packaging/systemd/${AGENT_SERVICE}.service"
      service_unit_target="/etc/systemd/system/${AGENT_SERVICE}.service"
      if [[ -f "$unit_source" ]] && ! cmp -s "$unit_source" "$service_unit_target"; then
        if [[ -f "$service_unit_target" ]]; then
          service_unit_backup="${BACKUP_DIR}/${AGENT_SERVICE}.service.$(date -u +%Y%m%dT%H%M%SZ).$$.bak"
          cp -p "$service_unit_target" "$service_unit_backup"
        fi
        install -m 0644 "$unit_source" "$service_unit_target"
        service_unit_changed=1
        systemctl daemon-reload
      fi
      ;;
    openrc)
      local init_source="${SOURCE_DIR}/packaging/openrc/${AGENT_SERVICE}"
      service_unit_target="/etc/init.d/${AGENT_SERVICE}"
      if [[ -f "$init_source" ]] && ! cmp -s "$init_source" "$service_unit_target"; then
        if [[ -f "$service_unit_target" ]]; then
          service_unit_backup="${BACKUP_DIR}/${AGENT_SERVICE}.openrc.$(date -u +%Y%m%dT%H%M%SZ).$$.bak"
          cp -p "$service_unit_target" "$service_unit_backup"
        fi
        install -m 0755 "$init_source" "$service_unit_target"
        service_unit_changed=1
      fi
      ;;
  esac
  service_stop || true
  install -m 0755 "$candidate" "${AGENT_BIN}.new"
  mv -f -- "${AGENT_BIN}.new" "$AGENT_BIN"
  if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
    systemctl reset-failed "$AGENT_SERVICE" >/dev/null 2>&1 || true
  fi
  if service_start; then
    sleep 6
    if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
      local active_state restart_count
      active_state="$(systemctl show -p ActiveState --value "$AGENT_SERVICE" 2>/dev/null || true)"
      restart_count="$(systemctl show -p NRestarts --value "$AGENT_SERVICE" 2>/dev/null || printf '0')"
      if [[ "$active_state" == "active" && "$restart_count" =~ ^[0-9]+$ && "$restart_count" -eq 0 ]]; then
        printf 'Agent updated and running. Previous binary backup: %s\n' "$backup"
        [[ -z "$download_dir" ]] || rm -rf -- "$download_dir"
        return 0
      fi
    elif rc-service "$AGENT_SERVICE" status >/dev/null 2>&1; then
      printf 'Agent updated and running. Previous binary backup: %s\n' "$backup"
      [[ -z "$download_dir" ]] || rm -rf -- "$download_dir"
      return 0
    fi
  fi

  error "updated Agent did not remain healthy; restoring the previous binary"
  service_stop || true
  if [[ -f "$backup" ]]; then
    cp -p "$backup" "$AGENT_BIN"
  fi
  if ((service_unit_changed)); then
    if [[ -n "$service_unit_backup" && -f "$service_unit_backup" ]]; then
      cp -p "$service_unit_backup" "$service_unit_target"
    else
      rm -f -- "$service_unit_target"
    fi
    if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
      systemctl daemon-reload || true
    fi
  fi
  service_start || true
  if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
    journalctl -u "$AGENT_SERVICE" -n 40 --no-pager >&2 || true
  elif [[ -f /var/log/sublinkx-relay-agent.log ]]; then
    tail -n 40 /var/log/sublinkx-relay-agent.log >&2 || true
  fi
  [[ -z "$download_dir" ]] || rm -rf -- "$download_dir"
  return 1
}

update_menu() {
  refresh_source || return 1
  load_source_dir || return 1
  install -m 0755 "${SOURCE_DIR}/sra" /usr/local/bin/sra
  if [[ "$MENU_ACTIVE" == 1 ]]; then
    printf 'Menu updated; reloading the menu...\n'
    exec /usr/local/bin/sra
  fi
  printf 'sra management menu updated.\n'
}

do_install() {
  load_source_dir || return 1
  choose_binary_source || return 1
  local -a installer_args=(--install-agent --binary-source "$BINARY_SOURCE")
  local allow_http="n"
  read -r -p 'Allow plain HTTP for an isolated development network? [y/N] ' allow_http
  if [[ "$allow_http" == "y" || "$allow_http" == "Y" || "$allow_http" == "yes" || "$allow_http" == "YES" ]]; then
    installer_args+=(--allow-http)
  fi
  bash "${SOURCE_DIR}/install.sh" "${installer_args[@]}"
}

do_uninstall() {
  load_source_dir || return 1
  bash "${SOURCE_DIR}/uninstall.sh"
}

run_action() {
  case "$1" in
    1|install) do_install ;;
    2|update) update_agent ;;
    3|menu) update_menu ;;
    4|uninstall) do_uninstall ;;
    5|token) update_token ;;
    6|settings) view_settings ;;
    7|start) service_start ;;
    8|stop) service_stop ;;
    9|restart) service_restart ;;
    10|status) service_status ;;
    11|logs) show_logs ;;
    12|enable)
      case "$SERVICE_MANAGER" in
        systemd) systemctl enable "$AGENT_SERVICE" ;;
        openrc) rc-update add "$AGENT_SERVICE" default ;;
      esac
      ;;
    13|disable)
      case "$SERVICE_MANAGER" in
        systemd) systemctl disable "$AGENT_SERVICE" ;;
        openrc) rc-update del "$AGENT_SERVICE" default ;;
      esac
      ;;
    0|exit) return 2 ;;
    *) error "unknown option: $1"; return 1 ;;
  esac
}

[[ "${EUID}" -eq 0 ]] || { error "run as root: sra (or sudo sra when sudo is installed)"; exit 1; }
detect_manager || exit 1
if [[ -r "$SOURCE_DIR_FILE" ]]; then
  IFS= read -r SOURCE_DIR < "$SOURCE_DIR_FILE" || true
fi

if (($#)); then
  if run_action "$1"; then
    exit 0
  else
    result=$?
    [[ "$result" -eq 2 ]] && exit 0
    exit "$result"
  fi
fi

MENU_ACTIVE=1
while true; do
  printf '\n————————————————————————————————————\n'
  printf '  SublinkX Relay Agent 管理脚本\n'
  printf '  Service manager: %s\n' "$SERVICE_MANAGER"
  printf '————————————————————————————————————\n'
  printf ' 0. 退出菜单\n'
  printf ' 1. 安装 Agent\n'
  printf ' 2. 更新 Agent\n'
  printf ' 3. 更新菜单脚本\n'
  printf ' 4. 卸载 Agent\n'
  printf ' 5. 更新 Agent 凭证\n'
  printf ' 6. 查看 Agent 配置\n'
  printf '————————————————————————————————————\n'
  printf ' 7. 启动 Agent\n'
  printf ' 8. 停止 Agent\n'
  printf ' 9. 重启 Agent\n'
  printf '10. 查看 Agent 状态\n'
  printf '11. 查看 Agent 日志\n'
  printf '————————————————————————————————————\n'
  printf '12. 启用开机启动\n'
  printf '13. 禁用开机启动\n'
  printf '————————————————————————————————————\n'
  read -r -p '请输入选项 [0-13]: ' choice || exit 0
  if run_action "$choice"; then
    :
  else
    result=$?
    [[ "$result" -eq 2 ]] && exit 0
    printf '\n操作未完成。\n'
  fi
done
