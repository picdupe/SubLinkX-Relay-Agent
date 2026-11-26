#!/usr/bin/env bash
set -Eeuo pipefail

AGENT_SERVICE="sublinkx-relay-agent"
AGENT_BIN="/usr/sbin/sublinkx-relay-agent"
CONFIG_DIR="/etc/sublinkx-agent"
CONFIG_FILE="${CONFIG_DIR}/agent.toml"
TOKEN_FILE="${CONFIG_DIR}/token"
STATE_DIR="/var/lib/sublinkx-agent"
BACKUP_DIR="${STATE_DIR}/backups"
SERVICE_MANAGER="auto"
HAPROXY_SERVICE="haproxy"
MANAGED_CONFIG="/etc/haproxy/sublinkx/relay.cfg"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
HAPROXY_RELOAD_OK=1

fail() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

read_config_value() {
  local key="$1"
  local value=""
  [[ -r "$CONFIG_FILE" ]] || return 0
  value="$(sed -nE "s/^[[:space:]]*${key}[[:space:]]*=[[:space:]]*\"([^\"]*)\"[[:space:]]*$/\1/p" "$CONFIG_FILE" | tail -n 1)"
  printf '%s' "$value"
}

latest_backup() {
  local pattern="$1"
  local -a matches=()
  shopt -s nullglob
  matches=("${BACKUP_DIR}"/${pattern})
  shopt -u nullglob
  ((${#matches[@]})) || return 0
  ls -1t -- "${matches[@]}" 2>/dev/null | head -n 1 || true
}

[[ "$(uname -s)" == "Linux" ]] || fail "this uninstaller supports Linux only"
[[ "${EUID}" -eq 0 ]] || fail "run as root: bash uninstall.sh (or sudo bash uninstall.sh when sudo is installed)"

if [[ -r "$CONFIG_FILE" ]]; then
  SERVICE_MANAGER="$(read_config_value service_manager)"
  HAPROXY_SERVICE="$(read_config_value service_name)"
  MANAGED_CONFIG="$(read_config_value managed_config)"
fi
SERVICE_MANAGER="${SERVICE_MANAGER:-auto}"
HAPROXY_SERVICE="${HAPROXY_SERVICE:-haproxy}"
MANAGED_CONFIG="${MANAGED_CONFIG:-/etc/haproxy/sublinkx/relay.cfg}"

[[ "$HAPROXY_SERVICE" =~ ^[A-Za-z0-9@_.-]+$ ]] || fail "invalid HAProxy service name in $CONFIG_FILE"
[[ "$MANAGED_CONFIG" =~ ^/[A-Za-z0-9/._-]+$ ]] || fail "invalid managed config path in $CONFIG_FILE"

if [[ -t 0 ]]; then
  read -r -p "Stop and remove SublinkX Relay Agent? HAProxy and Agent backups will be kept. [y/N] " answer
else
  fail "an interactive terminal is required to confirm uninstallation"
fi
[[ "$answer" == "y" || "$answer" == "Y" || "$answer" == "yes" || "$answer" == "YES" ]] || {
  printf 'Uninstallation cancelled.\n'
  exit 0
}

install -d -m 0750 "$BACKUP_DIR"

case "$SERVICE_MANAGER" in
  systemd)
    if command -v systemctl >/dev/null 2>&1; then
      systemctl disable --now "$AGENT_SERVICE" >/dev/null 2>&1 || true
    fi
    ;;
  openrc)
    if command -v rc-service >/dev/null 2>&1; then
      rc-service "$AGENT_SERVICE" stop >/dev/null 2>&1 || true
      rc-update del "$AGENT_SERVICE" default >/dev/null 2>&1 || true
    fi
    ;;
  auto)
    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
      SERVICE_MANAGER="systemd"
      systemctl disable --now "$AGENT_SERVICE" >/dev/null 2>&1 || true
    elif { [[ -d /run/openrc ]] || command -v rc-service >/dev/null 2>&1; } && command -v rc-service >/dev/null 2>&1; then
      SERVICE_MANAGER="openrc"
      rc-service "$AGENT_SERVICE" stop >/dev/null 2>&1 || true
      rc-update del "$AGENT_SERVICE" default >/dev/null 2>&1 || true
    else
      printf 'Warning: could not detect service manager; removing Agent files only.\n' >&2
    fi
    ;;
  *)
    fail "unsupported service_manager value in $CONFIG_FILE: $SERVICE_MANAGER"
    ;;
esac

if [[ -x "$AGENT_BIN" ]]; then
  if ! "$AGENT_BIN" --cleanup-firewall; then
    printf 'Warning: could not remove SublinkX-managed host firewall rules; inspect the firewall rules manually.\n' >&2
  fi
fi

case "$SERVICE_MANAGER" in
  systemd)
    dropin_dir="/etc/systemd/system/${HAPROXY_SERVICE}.service.d"
    dropin="${dropin_dir}/10-sublinkx-relay.conf"
    backup="$(latest_backup '10-sublinkx-relay.conf.*.bak')"
    if [[ -n "$backup" && -f "$backup" ]]; then
      cp -p "$backup" "$dropin"
      printf 'Restored HAProxy systemd drop-in from %s\n' "$backup"
    else
      rm -f -- "$dropin"
      printf 'Removed SublinkX HAProxy systemd drop-in.\n'
    fi
    rmdir --ignore-fail-on-non-empty "$dropin_dir" 2>/dev/null || true
    if command -v systemctl >/dev/null 2>&1; then
      if ! systemctl daemon-reload; then
        HAPROXY_RELOAD_OK=0
        printf 'Warning: systemd daemon-reload failed; the managed config will be left in place.\n' >&2
      fi
      if [[ "$HAPROXY_RELOAD_OK" -eq 1 ]] && systemctl is-active --quiet "$HAPROXY_SERVICE"; then
        if ! systemctl reload "$HAPROXY_SERVICE"; then
          HAPROXY_RELOAD_OK=0
          printf 'Warning: HAProxy reload failed; the managed config will be left in place. Reload HAProxy manually after checking its service configuration.\n' >&2
        fi
      fi
    fi
    ;;
  openrc)
    conf="/etc/conf.d/${HAPROXY_SERVICE}"
    backup="$(latest_backup "${HAPROXY_SERVICE}.*.bak")"
    if [[ -n "$backup" && -f "$backup" ]]; then
      cp -p "$backup" "$conf"
      printf 'Restored OpenRC HAProxy options from %s\n' "$backup"
    elif [[ -f "$conf" ]]; then
      temporary="$(mktemp "${conf}.sublinkx.XXXXXX")"
      awk -v marker="# SublinkX managed config: ${MANAGED_CONFIG}" -v managed="$MANAGED_CONFIG" '
        $0 == marker {
          if (getline > 0) {
            if (($0 ~ /^EXTRAOPTS=/ || $0 ~ /^OPTIONS=/) && index($0, managed) > 0) next
            print
          }
          next
        }
        { print }
      ' "$conf" > "$temporary"
      chmod --reference="$conf" "$temporary"
      mv -f -- "$temporary" "$conf"
      printf 'Removed SublinkX-managed HAProxy options from %s\n' "$conf"
    fi
    if command -v rc-service >/dev/null 2>&1 && rc-service "$HAPROXY_SERVICE" status >/dev/null 2>&1; then
      if ! rc-service "$HAPROXY_SERVICE" reload; then
        HAPROXY_RELOAD_OK=0
        printf 'Warning: HAProxy reload failed; the managed config will be left in place. Reload HAProxy manually after checking its service configuration.\n' >&2
      fi
    fi
    ;;
esac

if [[ -f "$MANAGED_CONFIG" && "$HAPROXY_RELOAD_OK" -eq 1 ]]; then
  mv -- "$MANAGED_CONFIG" "${BACKUP_DIR}/relay-managed-config.${STAMP}.bak"
  printf 'Preserved managed HAProxy config at %s/relay-managed-config.%s.bak\n' "$BACKUP_DIR" "$STAMP"
fi

rm -f -- "$AGENT_BIN" "$TOKEN_FILE" "$CONFIG_FILE" "${CONFIG_DIR}/source_dir" /usr/local/bin/sra
case "$SERVICE_MANAGER" in
  systemd) rm -f -- "/etc/systemd/system/${AGENT_SERVICE}.service"; systemctl daemon-reload >/dev/null 2>&1 || true ;;
  openrc) rm -f -- "/etc/init.d/${AGENT_SERVICE}" ;;
esac
rmdir --ignore-fail-on-non-empty "$CONFIG_DIR" 2>/dev/null || true

cat <<EOF
SublinkX Relay Agent removed.
State and backups remain in: $STATE_DIR
Agent source/build files were not removed from the current directory.
EOF
