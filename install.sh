#!/usr/bin/env bash
set -euo pipefail
LC_ALL=C
export LC_ALL

# careless-tunnel installer for Linux (server and owner roles).
#
# - Resolves one exact release tag, requires exactly one SHA256SUMS entry for the
#   expected archive, verifies its SHA-256, inspects every archive member and
#   extracts only the single regular `careless-tunnel` binary.
# - Never prints the shared tunnel token. It is stored in
#   /etc/careless-tunnel/tunnel.env (0600 root:root: systemd reads
#   EnvironmentFile= as root before dropping privileges) and referenced by
#   hardened systemd units.
# - Restarts the service after every install, upgrade, flag change or
#   --rotate-token so the running process always uses the new binary and token.
# - Owner role: --expose seeds /var/lib/careless-tunnel/mappings.json (a systemd
#   StateDirectory=, the only path the hardened unit may write), which the owner
#   loads with --config and updates on every edit made in its local dashboard
#   (http://127.0.0.1:24532). An existing file is kept across re-runs. The
#   final banner shows the dashboard URL the started owner reports in
#   /var/lib/careless-tunnel/dashboard.url (or says it is running headless).
# - Server invites: `serve --invite-bind` (loopback only) serves the static
#   /_ct/bootstrap.sh and /_ct/bootstrap.ps1 scripts and POST /_ct/redeem; a
#   managed Caddy/Nginx proxy routes the whole /_ct/ prefix there over HTTPS
#   only (port 80 only redirects and answers ACME challenges).
# - Automatic HTTPS: `--auto-https <domain>` lets owners add any hostname under
#   an approved domain from their dashboard. The unprivileged server only
#   writes the claimed hostnames to
#   /var/lib/careless-tunnel-server/auto-https-requests.json; the root helper
#   `careless-tunnel auto-https-sync` (a oneshot unit started by a path unit
#   and a timer) obtains the certificates with Certbot and writes the Nginx
#   sites into /etc/nginx/conf.d/careless-tunnel-hosts.conf, which it owns.

DEFAULT_REPO="mrborghini/careless-tunnel"
DEFAULT_VERSION="latest"
DEFAULT_BIND="0.0.0.0:9000"
DEFAULT_HTTP_BIND="0.0.0.0:80"
DEFAULT_TLS_BIND="0.0.0.0:443"
DEFAULT_STATUS_BIND="127.0.0.1:9001"
DEFAULT_INVITE_BIND="127.0.0.1:9002"
DEFAULT_AUTO_HTTPS_HTTP_BIND="127.0.0.1:9080"
INVITE_PATH="/_ct/"
MIN_OWNER_MINOR_VERSION=3
SERVICE_USER="careless-tunnel"
ALL_ROLES=(server owner monitor)
TOKEN_MIN_BYTES=32
TOKEN_MAX_BYTES=4096
TOKEN_FILE_MAX_BYTES=16384
MAX_BINARY_BYTES=$((256 * 1024 * 1024))
MAX_ARCHIVE_MEMBERS=16
MAX_ARCHIVE_BYTES=$((320 * 1024 * 1024))
MAX_MANIFEST_BYTES=$((1024 * 1024))
MAX_PORT_SPECS=128
MAX_DOMAIN_ROUTES=64
TOKEN_FILE_HINT="/path/to/tunnel.token"
TOKEN_ENV_PATH="/etc/careless-tunnel/tunnel.env"
OWNER_STATE_DIR="/var/lib/careless-tunnel"
OWNER_MAPPINGS_PATH="${OWNER_STATE_DIR}/mappings.json"
OWNER_DASHBOARD_FILE="dashboard.url"
DASHBOARD_URL="http://127.0.0.1:24532"
# Automatic HTTPS: the server (unprivileged) owns SERVER_STATE_DIR and writes
# the requests file there; only root writes below AUTO_HTTPS_STATE_DIR, so the
# server can never redirect a write of the root helper.
AUTO_HTTPS_UNIT="careless-tunnel-auto-https"
AUTO_HTTPS_MIN_VERSION="v0.4.0"
MAX_AUTO_HTTPS_DOMAINS=16
MAX_AUTO_HTTPS_ADDRESSES=4
SERVER_STATE_DIR="/var/lib/careless-tunnel-server"
AUTO_HTTPS_STATE_DIR="/var/lib/careless-tunnel-auto-https"
AUTO_HTTPS_REQUESTS_PATH="${SERVER_STATE_DIR}/auto-https-requests.json"
AUTO_HTTPS_STATUS_PATH="${AUTO_HTTPS_STATE_DIR}/status.json"
AUTO_HTTPS_NGINX_CONF="/etc/nginx/conf.d/careless-tunnel-hosts.conf"
CADDY_IMPORT_LINE="import /etc/caddy/conf.d/*.caddy"
CADDY_IMPORT_MARKER="# Added by careless-tunnel install.sh (removed by --uninstall --role server)"
PROXY_MANAGED_HEADER="# Managed by careless-tunnel install.sh; removed by --uninstall --role server."

ROLE="server"
VERSION="${DEFAULT_VERSION}"
REPO="${DEFAULT_REPO}"
BIND="${DEFAULT_BIND}"
ENABLE_DOMAINS=0
HTTP_BIND=""
TLS_BIND=""
ALLOW_LOW_PORTS=0
ENABLE_UFW=0
ROTATE_TOKEN=0
TOKEN_FILE=""
SERVER_ADDR=""
EXPOSE_SPECS=""
TARGET_IP=""
DRY_RUN=0
UNINSTALL=0
PURGE=0
STATUS_BIND=""
INVITE_BIND=""
INVITE_PUBLIC_URL=""
INVITE_HOST=""
NO_INVITES=0
PROXY_BODY_LIMIT=""

DOMAINS=()
HTTPS_PROXIES=()
AUTO_HTTPS_DOMAINS=()
PUBLIC_ADDRESSES=()
UFW_RULES=()
MANIFEST_SHAS=()
MANIFEST_NAMES=()

INSTALL_ROOT="${CARELESS_INSTALL_ROOT:-}"
RELEASE_BASE_URL="${CARELESS_RELEASE_BASE_URL:-}"
SKIP_CHOWN="${CARELESS_SKIP_CHOWN:-0}"

RESOLVED_TAG=""
TOKEN_VALUE=""
MAPPINGS_KEPT=0
PROXY_BACKEND=""
GITHUB_CURL_CFG=""
UNINSTALL_ERRORS=0

if [[ -n "${CARELESS_MOCK_BIN:-}" ]]; then
  export PATH="${CARELESS_MOCK_BIN}:${PATH}"
fi

TMP_DIR=""
AUTO_HTTPS_TRIGGERS_PAUSED=0
cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
  # An install that stopped half-way must not leave automatic HTTPS switched
  # off: pause_auto_https_triggers stopped these two units.
  if [[ "${AUTO_HTTPS_TRIGGERS_PAUSED}" -eq 1 ]]; then
    systemctl start "${AUTO_HTTPS_UNIT}.path" "${AUTO_HTTPS_UNIT}.timer" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
careless-tunnel installer

Usage:
  install.sh [OPTIONS]

Common options:
  --role <server|owner|monitor> Role to install or uninstall (default: server).
                                The monitor role is supported for --uninstall/--purge only.
  --version <latest|vX.Y.Z>     Release version to install (default: latest, resolved to one exact tag)
  --repo <owner/name>           GitHub repository (default: mrborghini/careless-tunnel)
  --token-file <path>           Read the tunnel token from a file (raw token or CARELESS_TUNNEL_TOKEN=<token>)
  --dry-run                     Print planned actions without writing anything
  --uninstall                   Stop/disable the role's service and remove its unit; shared files are
                                kept while another careless-tunnel role remains installed
  --purge                       Same as --uninstall, plus remove /etc/careless-tunnel and the system
                                user once no other role remains
  -h, --help                    Show this help message

Server options (--role server):
  --bind <ip:port>              QUIC server bind address (default: 0.0.0.0:9000)
  --domain <host>               Hostname that points at this server (repeatable; implies
                                --enable-domains). Releases after v0.3.0 show it in the owner
                                dashboard as a name that can be shared. This is NOT a server-side
                                allowlist: any token holder may claim any hostname.
  --enable-domains              Enable native HTTP (:80) and TLS SNI (:443) domain routing
  --http-bind <ip:port>         HTTP Host routing bind address (default: 0.0.0.0:80 when enabled,
                                127.0.0.1:9080 with --auto-https)
  --tls-bind <ip:port>          TLS SNI routing bind address (default: 0.0.0.0:443 when enabled)
  --https-proxy <host:port>     Configure Caddy, or Nginx + Certbot, as HTTPS proxy -> 127.0.0.1:<port>
                                (releases after v0.3.0 show https://<host> in the owner dashboard
                                for whoever shares tcp:<port>; when several hosts use one
                                port, the first one listed is shown)
  --auto-https <domain>         Approve a domain for automatic HTTPS (repeatable): owners may then add
                                any hostname under it from their dashboard, and this server obtains
                                the certificate and sets up the HTTPS site by itself. Needs Nginx +
                                Certbot and careless-tunnel v0.4.0 or newer; --http-bind then
                                defaults to 127.0.0.1:9080 and must stay on a loopback address
  --public-address <ip>         Public address of this server, which those hostnames must point at
                                (repeatable; only with --auto-https). Default: the source address of
                                the default route; required when that is a private address (NAT)
  --proxy-body-limit <size>     Largest request body (upload) the Nginx sites of --https-proxy and
                                --auto-https accept, e.g. 256m (digits plus an optional k, m or g;
                                Nginx allows 1m by default). Not needed with Caddy, which has no limit
  --allow-low-ports             Grant CAP_NET_BIND_SERVICE so owners may claim ports below 1024
  --ufw                         Allow the configured non-loopback listener ports via UFW
  --rotate-token                Generate a new tunnel token and restart the server
  --status-bind <ip:port>       Loopback admin API used by `careless-tunnel invite`
                                (default with --https-proxy or an invite flag: 127.0.0.1:9001)
  --invite-bind <ip:port>       Loopback endpoint serving only /_ct/bootstrap.sh, /_ct/bootstrap.ps1
                                and POST /_ct/redeem, reached through the HTTPS proxy
                                (default with --https-proxy or --invite-public-url: 127.0.0.1:9002)
  --invite-public-url <url>     https://<host>[:port] printed in invite commands
                                (default with --https-proxy: https://<first proxy host>)
  --no-invites                  Do not enable `careless-tunnel invite` endpoints

Owner options (--role owner, releases v0.3.0 and newer):
  --server <host[:port]>        Public tunnel server address (required)
  --expose "<specs>"            Space-separated specs, e.g. "domain:dnd.example.com:30000 tcp:25565" (required).
                                Seeds /var/lib/careless-tunnel/mappings.json on the first install; afterwards
                                the file keeps the mappings edited in the dashboard at http://127.0.0.1:24532
  --target-ip <ip>              Optional local forwarding IP (defaults to 127.0.0.1)

Environment variables:
  CARELESS_TUNNEL_TOKEN         Shared tunnel token (prefer --token-file; never printed)
  CARELESS_DASHBOARD_WAIT_SECS  Seconds an owner install waits for the dashboard to report
                                its address (default 15)
  GITHUB_TOKEN                  Optional token, sent only to https://github.com/ and
                                https://api.github.com/ through a 0600 curl config file
EOF
}

log() {
  printf '[careless-tunnel] %s\n' "$*"
}

warn() {
  printf '[careless-tunnel] WARNING: %s\n' "$*" >&2
}

die() {
  printf '[careless-tunnel] ERROR: %s\n' "$*" >&2
  exit 1
}

record_error() {
  warn "$*"
  UNINSTALL_ERRORS=$((UNINSTALL_ERRORS + 1))
}

# Returns success when a system tool may be used. With CARELESS_INSTALL_ROOT
# (test mode) only tools resolved from CARELESS_MOCK_BIN qualify, so tests can
# never reach the host's systemctl, useradd, userdel, ufw, caddy, nginx or certbot.
sys_cmd_available() {
  local name="$1"
  local resolved
  resolved="$(command -v "${name}" 2>/dev/null)" || return 1
  if [[ -n "${INSTALL_ROOT}" ]]; then
    if [[ -z "${CARELESS_MOCK_BIN:-}" || "${resolved}" != "${CARELESS_MOCK_BIN}/"* ]]; then
      return 1
    fi
  fi
  return 0
}

ensure_tmp_dir() {
  if [[ -z "${TMP_DIR}" ]]; then
    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/careless-tunnel.XXXXXXXX")"
    chmod 0700 "${TMP_DIR}"
  fi
}

# With a third argument `quiet`, the rejected value is never echoed (URLs may
# carry credentials or secret query strings).
reject_unsafe_chars() {
  local label="$1"
  local value="$2"
  local quiet="${3:-}"
  local unsafe_re='[;|&$`'\''"\\<>(){}]'
  if [[ -z "${value}" ]]; then
    die "${label} cannot be empty"
  fi
  if [[ "${value}" == *$'\n'* || "${value}" == *$'\r'* || "${value}" == *$'\t'* ]]; then
    die "${label} must not contain newlines or tabs"
  fi
  if [[ "${value}" =~ ${unsafe_re} ]]; then
    if [[ "${quiet}" == "quiet" ]]; then
      die "${label} contains forbidden shell characters"
    fi
    die "${label} contains forbidden shell characters: ${value}"
  fi
}

# Ports: 1-5 ASCII digits (length is bounded before any arithmetic), 1..=65535.
validate_port() {
  local label="$1"
  local port="$2"
  if [[ ! "${port}" =~ ^[0-9]{1,5}$ ]]; then
    die "${label} has invalid port: ${port}"
  fi
  if (( 10#${port} < 1 || 10#${port} > 65535 )); then
    die "${label} port out of range (1-65535): ${port}"
  fi
}

# Dotted-quad IPv4 exactly as Rust's Ipv4Addr parser accepts it: four decimal
# octets 0..=255 without leading zeros.
is_ipv4_literal() {
  local value="$1"
  local re='^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$'
  [[ "${value}" =~ ${re} ]] || return 1
  local -a octets=("${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}")
  local octet
  for octet in "${octets[@]}"; do
    if [[ "${octet}" != "0" && "${octet}" == 0* ]]; then
      return 1
    fi
    if (( 10#${octet} > 255 )); then
      return 1
    fi
  done
  return 0
}

# Counts colon-separated groups of 1-4 hex digits; an empty string has 0 groups.
HEX_GROUP_COUNT=0
count_hex_groups() {
  local rest="$1"
  local part
  HEX_GROUP_COUNT=0
  if [[ -z "${rest}" ]]; then
    return 0
  fi
  while :; do
    part="${rest%%:*}"
    [[ "${part}" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
    HEX_GROUP_COUNT=$((HEX_GROUP_COUNT + 1))
    if [[ "${rest}" != *:* ]]; then
      break
    fi
    rest="${rest#*:}"
  done
  return 0
}

# IPv6 literal grammar matching Rust's Ipv6Addr parser: up to eight 1-4 digit
# hex groups, at most one `::` (which replaces at least one group), and an
# optional trailing dotted IPv4 that counts as two groups. No zone ids.
is_ipv6_literal() {
  local value="$1"
  [[ -n "${value}" && "${value}" =~ ^[0-9A-Fa-f:.]+$ && "${value}" == *:* ]] || return 1
  local address="${value}"
  if [[ "${value}" == *.* ]]; then
    local ipv4_tail="${value##*:}"
    is_ipv4_literal "${ipv4_tail}" || return 1
    address="${value%:*}:0:0"
  fi
  if [[ "${address}" == *::*::* ]]; then
    return 1
  fi
  if [[ "${address}" == *::* ]]; then
    local left="${address%%::*}"
    local right="${address#*::}"
    local left_count right_count
    count_hex_groups "${left}" || return 1
    left_count="${HEX_GROUP_COUNT}"
    count_hex_groups "${right}" || return 1
    right_count="${HEX_GROUP_COUNT}"
    (( left_count + right_count <= 7 )) || return 1
  else
    count_hex_groups "${address}" || return 1
    (( HEX_GROUP_COUNT == 8 )) || return 1
  fi
  return 0
}

is_ip_literal() {
  is_ipv4_literal "$1" || is_ipv6_literal "$1"
}

extract_port_from_addr() {
  local addr="$1"
  printf '%s' "${addr##*:}"
}

bind_host_of() {
  local addr="$1"
  local host="${addr%:*}"
  host="${host#[}"
  host="${host%]}"
  printf '%s' "${host}"
}

is_loopback_host() {
  case "$1" in
    127.*|::1|0:0:0:0:0:0:0:1) return 0 ;;
  esac
  return 1
}

# IPv4 ranges no visitor on the internet can reach: private networks (RFC
# 1918), carrier-grade NAT (100.64/10), link-local, loopback and 0/8. Expects
# a value is_ipv4_literal accepted.
is_private_ipv4() {
  local first second
  IFS=. read -r first second _ _ <<< "$1"
  if (( first == 10 || first == 127 || first == 0 )); then
    return 0
  fi
  if (( first == 172 && second >= 16 && second <= 31 )); then
    return 0
  fi
  if (( first == 192 && second == 168 )); then
    return 0
  fi
  if (( first == 100 && second >= 64 && second <= 127 )); then
    return 0
  fi
  if (( first == 169 && second == 254 )); then
    return 0
  fi
  return 1
}

# Global unicast IPv6 (2000::/3); link-local and unique local addresses are not.
is_global_ipv6() {
  [[ "$1" =~ ^[23][0-9A-Fa-f]{3}: ]]
}

# Prints the source address this machine uses to reach <probe> (the address
# on the interface of its default route), or nothing when there is no route.
# Nothing is sent: the kernel only looks the route up.
route_source_address() {
  local family="$1"
  local probe="$2"
  local output
  sys_cmd_available ip || return 0
  output="$(ip "-${family}" route get "${probe}" 2>/dev/null)" || return 0
  awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }' <<< "${output}"
}

# Fills PUBLIC_ADDRESSES when --public-address was not given. A server behind
# NAT only knows its private address, so that case stops and asks.
detect_public_addresses() {
  local ipv4 ipv6
  ipv4="$(route_source_address 4 1.1.1.1)"
  ipv6="$(route_source_address 6 2606:4700:4700::1111)"
  if [[ -n "${ipv4}" ]] && is_ipv4_literal "${ipv4}"; then
    if is_private_ipv4 "${ipv4}"; then
      die "--auto-https needs this server's public address, but its default route uses the private address ${ipv4} (the server is behind NAT); pass --public-address <ip> with the address the DNS records will point at"
    fi
    PUBLIC_ADDRESSES+=("${ipv4}")
  fi
  if [[ -n "${ipv6}" ]] && is_ipv6_literal "${ipv6}" && is_global_ipv6 "${ipv6}"; then
    PUBLIC_ADDRESSES+=("$(lower "${ipv6}")")
  fi
  if [[ ${#PUBLIC_ADDRESSES[@]} -eq 0 ]]; then
    die "--auto-https could not detect this server's public address; pass --public-address <ip> with the address the DNS records will point at"
  fi
  log "Detected public address(es) for automatic HTTPS: ${PUBLIC_ADDRESSES[*]} (override with --public-address)"
}

# Bind addresses must parse as Rust `SocketAddr`: `<ipv4>:<port>` or
# `[<ipv6>]:<port>`. Hostnames are rejected.
validate_socket_addr() {
  local label="$1"
  local value="$2"
  reject_unsafe_chars "${label}" "${value}"
  if [[ "${value}" =~ [[:space:]] ]]; then
    die "${label} must not contain whitespace: ${value}"
  fi
  local re_v6='^\[([^]]+)\]:([^:]+)$'
  local re_v4='^([0-9.]+):([^:]+)$'
  local host port
  if [[ "${value}" =~ ${re_v6} ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
    is_ipv6_literal "${host}" || die "${label} is not a valid IPv6 socket address: ${value}"
  elif [[ "${value}" =~ ${re_v4} ]]; then
    host="${BASH_REMATCH[1]}"
    port="${BASH_REMATCH[2]}"
    is_ipv4_literal "${host}" || die "${label} is not a valid IPv4 socket address: ${value}"
  else
    die "${label} must be <ipv4>:<port> or [<ipv6>]:<port> (hostnames are not accepted): ${value}"
  fi
  validate_port "${label}" "${port}"
}

# Validates one RFC 1123 label sequence. Splitting uses parameter expansion so
# empty labels (`a..b`, `.a.b`, `a.b..`) are always detected.
validate_label_sequence() {
  local label="$1"
  local raw="$2"
  local host="$3"
  local rest="${host}"
  local part
  LAST_HOST_LABEL=""
  while :; do
    part="${rest%%.*}"
    if [[ -z "${part}" || ${#part} -gt 63 ]]; then
      die "${label} has an empty or over-long label in: ${raw}"
    fi
    if [[ ! "${part}" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$ ]]; then
      die "${label} has invalid RFC 1123 label '${part}' in: ${raw}"
    fi
    LAST_HOST_LABEL="${part}"
    if [[ "${rest}" != *.* ]]; then
      break
    fi
    rest="${rest#*.}"
  done
}

LAST_HOST_LABEL=""
validate_hostname() {
  local label="$1"
  local raw="$2"
  reject_unsafe_chars "${label}" "${raw}"
  if [[ "${raw}" =~ [[:space:]] ]]; then
    die "${label} must not contain whitespace: ${raw}"
  fi
  local host="${raw%.}"
  if [[ -z "${host}" || ${#host} -gt 253 ]]; then
    die "${label} has invalid length: ${raw}"
  fi
  if [[ "${host}" != *.* ]]; then
    die "${label} must be a fully qualified domain name: ${raw}"
  fi
  if is_ip_literal "${host}"; then
    die "${label} cannot be an IP address: ${raw}"
  fi
  validate_label_sequence "${label}" "${raw}" "${host}"
  if [[ "${LAST_HOST_LABEL}" =~ ^[0-9]+$ ]]; then
    die "${label} cannot have an all-numeric top-level label: ${raw}"
  fi
}

validate_server_arg() {
  local value="$1"
  reject_unsafe_chars "--server" "${value}"
  if [[ "${value}" =~ [[:space:]] ]]; then
    die "--server must not contain whitespace: ${value}"
  fi
  local host port=""
  local re_v6='^\[([^]]+)\](:([^:]*))?$'
  if [[ "${value}" =~ ${re_v6} ]]; then
    host="${BASH_REMATCH[1]}"
    if [[ -n "${BASH_REMATCH[2]}" ]]; then
      port="${BASH_REMATCH[3]}"
      validate_port "--server" "${port}"
    fi
    is_ipv6_literal "${host}" || die "--server has invalid IPv6 address: ${value}"
    return 0
  fi
  if [[ "${value}" == *:*:* ]]; then
    die "--server IPv6 addresses must use brackets, e.g. [2001:db8::1]:9000: ${value}"
  fi
  host="${value%%:*}"
  if [[ "${value}" == *:* ]]; then
    port="${value#*:}"
    validate_port "--server" "${port}"
  fi
  if is_ipv4_literal "${host}"; then
    return 0
  fi
  local trimmed="${host%.}"
  if [[ -z "${trimmed}" || ${#trimmed} -gt 253 ]]; then
    die "--server has invalid host: ${value}"
  fi
  validate_label_sequence "--server" "${value}" "${trimmed}"
}

validate_ip_arg() {
  local value="$1"
  reject_unsafe_chars "--target-ip" "${value}"
  is_ip_literal "${value}" || die "--target-ip is not a valid IPv4 or IPv6 address: ${value}"
}

# Validates the complete --expose list with the owner's own rules before it
# seeds mappings.json: every item, duplicates (a domain: spec is both the http:
# and the tls: route of its host) and the per-owner limits.
validate_expose_specs() {
  local raw="$1"
  reject_unsafe_chars "--expose" "${raw}"
  local -a items=()
  read -r -a items <<< "${raw}"
  if [[ ${#items[@]} -eq 0 ]]; then
    die "--expose must contain at least one specification"
  fi
  local item kind rest host port key
  local seen=$'\n'
  local port_count=0 route_count=0
  for item in "${items[@]}"; do
    if [[ "${item}" != *:* ]]; then
      die "--expose contains invalid specification: ${item}"
    fi
    kind="${item%%:*}"
    rest="${item#*:}"
    case "${kind}" in
      tcp|udp)
        validate_port "--expose (${item})" "${rest}"
        ;;
      domain|http|tls)
        if [[ "${rest}" != *:* ]]; then
          die "--expose domain spec must be ${kind}:<host>:<local_port>: ${item}"
        fi
        host="${rest%:*}"
        port="${rest##*:}"
        validate_hostname "--expose (${item})" "${host}"
        validate_port "--expose (${item})" "${port}"
        ;;
      *)
        die "--expose has unsupported spec kind '${kind}' in: ${item}"
        ;;
    esac
    local -a keys=()
    case "${kind}" in
      tcp|udp)
        keys=("${kind}:$((10#${rest}))")
        port_count=$((port_count + 1))
        ;;
      domain)
        host="$(lower "${host%.}")"
        keys=("http:${host}" "tls:${host}")
        ;;
      *)
        host="$(lower "${host%.}")"
        keys=("${kind}:${host}")
        ;;
    esac
    if [[ "${kind}" != tcp && "${kind}" != udp ]]; then
      route_count=$((route_count + ${#keys[@]}))
    fi
    for key in "${keys[@]}"; do
      if [[ "${seen}" == *$'\n'"${key}"$'\n'* ]]; then
        die "--expose contains a duplicate or overlapping specification: ${item}"
      fi
      seen+="${key}"$'\n'
    done
  done
  if (( port_count > MAX_PORT_SPECS )); then
    die "--expose may contain at most ${MAX_PORT_SPECS} tcp:/udp: ports"
  fi
  if (( route_count > MAX_DOMAIN_ROUTES )); then
    die "--expose may contain at most ${MAX_DOMAIN_ROUTES} domain routes (a domain: spec counts as two)"
  fi
}

validate_https_proxy() {
  local value="$1"
  reject_unsafe_chars "--https-proxy" "${value}"
  if [[ "${value}" != *:* ]]; then
    die "--https-proxy must be in <domain>:<tunnel_port> format: ${value}"
  fi
  local host="${value%:*}"
  local port="${value##*:}"
  validate_hostname "--https-proxy" "${host}"
  validate_port "--https-proxy" "${port}"
}

lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

auto_https_enabled() {
  [[ ${#AUTO_HTTPS_DOMAINS[@]} -gt 0 ]]
}

# An approved domain is validated like any hostname and kept the way
# `careless-tunnel` normalizes it (lower case, no trailing dot), once.
add_auto_https_domain() {
  local raw="$1"
  validate_hostname "--auto-https" "${raw}"
  local domain existing
  domain="$(lower "${raw%.}")"
  for existing in ${AUTO_HTTPS_DOMAINS[@]+"${AUTO_HTTPS_DOMAINS[@]}"}; do
    if [[ "${existing}" == "${domain}" ]]; then
      return 0
    fi
  done
  AUTO_HTTPS_DOMAINS+=("${domain}")
}

# Prints the eight groups of an IPv6 address that is_ipv6_literal accepted, as
# decimal numbers separated by spaces.
ipv6_groups() {
  local value="$1"
  if [[ "${value}" == *.* ]]; then
    local a b c d
    IFS=. read -r a b c d <<< "${value##*:}"
    value="${value%:*}:$(printf '%x:%x' $(( 10#${a} * 256 + 10#${b} )) $(( 10#${c} * 256 + 10#${d} )))"
  fi
  local left="${value}" right="" gap=0
  if [[ "${value}" == *::* ]]; then
    left="${value%%::*}"
    right="${value#*::}"
    gap=1
  fi
  local -a head=() tail=()
  if [[ -n "${left}" ]]; then
    IFS=: read -r -a head <<< "${left}"
  fi
  if [[ -n "${right}" ]]; then
    IFS=: read -r -a tail <<< "${right}"
  fi
  local missing=0
  if (( gap == 1 )); then
    missing=$(( 8 - ${#head[@]} - ${#tail[@]} ))
  fi
  local group output=""
  for group in ${head[@]+"${head[@]}"}; do
    output+="$(( 16#${group} )) "
  done
  while (( missing > 0 )); do
    output+="0 "
    missing=$(( missing - 1 ))
  done
  for group in ${tail[@]+"${tail[@]}"}; do
    output+="$(( 16#${group} )) "
  done
  printf '%s' "${output% }"
}

# Whether the server would refuse <address> as --auto-https-address: the rule
# of `public_addresses` in src/cli.rs, which this must not be laxer than. A
# value the server refuses would be written into its unit and keep it from
# starting. Loopback, unspecified, link-local, multicast and broadcast
# addresses, in whatever way they are written; an IPv4-mapped IPv6 address
# (::ffff:127.0.0.1) counts as the IPv4 address it stands for.
is_unusable_public_address() {
  local value="$1" a b c d
  if is_ipv4_literal "${value}"; then
    IFS=. read -r a b c d <<< "${value}"
    a=$(( 10#${a} )); b=$(( 10#${b} )); c=$(( 10#${c} )); d=$(( 10#${d} ))
  else
    local -a g=()
    read -r -a g <<< "$(ipv6_groups "${value}")"
    if (( g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 65535 )); then
      a=$(( g[6] >> 8 )); b=$(( g[6] & 255 )); c=$(( g[7] >> 8 )); d=$(( g[7] & 255 ))
    else
      # :: and ::1
      if (( g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0 && g[6] == 0 && g[7] <= 1 )); then
        return 0
      fi
      # fe80::/10 (link-local) and ff00::/8 (multicast)
      if (( (g[0] & 65472) == 65152 || (g[0] & 65280) == 65280 )); then
        return 0
      fi
      return 1
    fi
  fi
  if (( a == 127 || (a == 0 && b == 0 && c == 0 && d == 0) || (a == 169 && b == 254) )); then
    return 0
  fi
  if (( (a >= 224 && a <= 239) || (a == 255 && b == 255 && c == 255 && d == 255) )); then
    return 0
  fi
  return 1
}

add_public_address() {
  local value="$1"
  reject_unsafe_chars "--public-address" "${value}"
  is_ip_literal "${value}" || die "--public-address is not a valid IPv4 or IPv6 address: ${value}"
  value="$(lower "${value}")"
  if is_unusable_public_address "${value}"; then
    die "--public-address must be an address visitors reach this server at, not ${value}"
  fi
  local existing
  for existing in ${PUBLIC_ADDRESSES[@]+"${PUBLIC_ADDRESSES[@]}"}; do
    if [[ "${existing}" == "${value}" ]]; then
      return 0
    fi
  done
  PUBLIC_ADDRESSES+=("${value}")
}

# The same rule as `auto-https-sync --body-limit`; Nginx reads the value as
# client_max_body_size.
validate_body_limit() {
  local value="$1"
  reject_unsafe_chars "--proxy-body-limit" "${value}"
  if [[ ! "${value}" =~ ^[0-9]{1,9}[kKmMgG]?$ ]]; then
    die "--proxy-body-limit must be digits with an optional k, m or g, for example 256m: ${value}"
  fi
}

# Invite commands must use HTTPS: redemption hands out the tunnel token. Only
# an origin is accepted (no path). The value is never echoed in errors, since a
# mistyped URL may carry credentials or a secret query string.
validate_invite_public_url() {
  local value="$1"
  reject_unsafe_chars "--invite-public-url" "${value}" quiet
  if [[ "${value}" =~ [[:space:]] ]]; then
    die "--invite-public-url must not contain whitespace"
  fi
  local re='^[Hh][Tt][Tt][Pp][Ss]://([A-Za-z0-9.-]+)(:([0-9]{1,5}))?/?$'
  if [[ ! "${value}" =~ ${re} ]]; then
    die "--invite-public-url must be https://<host>[:port] without a path, query, fragment or credentials"
  fi
  local host="${BASH_REMATCH[1]}"
  local port="${BASH_REMATCH[3]}"
  validate_hostname "--invite-public-url" "${host}"
  if [[ -n "${port}" ]]; then
    validate_port "--invite-public-url" "${port}"
  fi
  host="$(lower "${host%.}")"
  INVITE_HOST="${host}"
  INVITE_PUBLIC_URL="https://${host}${port:+:${port}}"
}

# The invite endpoint is loopback-only (validated in resolve_invite_settings),
# so the proxy reaches it at exactly its bind address.
invite_upstream() {
  printf '%s' "${INVITE_BIND}"
}

# Returns success when the managed HTTPS proxy for <host> should route the
# /_ct/ prefix (bootstrap scripts and POST /_ct/redeem) to the invite endpoint.
proxy_routes_invites() {
  [[ -n "${INVITE_BIND}" && -n "${INVITE_HOST}" ]] || return 1
  [[ "$(lower "${1%.}")" == "${INVITE_HOST}" ]]
}

# Checks the --auto-https flags before anything is written. With it, Nginx
# terminates TLS for the claimed hostnames and forwards to the server's HTTP
# Host listener, which install_server defaulted to loopback.
resolve_auto_https_settings() {
  if ! auto_https_enabled; then
    if [[ ${#PUBLIC_ADDRESSES[@]} -gt 0 ]]; then
      die "--public-address is only used together with --auto-https <domain>"
    fi
    return 0
  fi
  if (( ${#AUTO_HTTPS_DOMAINS[@]} > MAX_AUTO_HTTPS_DOMAINS )); then
    die "--auto-https may be given for at most ${MAX_AUTO_HTTPS_DOMAINS} domains"
  fi
  if (( ${#PUBLIC_ADDRESSES[@]} > MAX_AUTO_HTTPS_ADDRESSES )); then
    die "--public-address may be given at most ${MAX_AUTO_HTTPS_ADDRESSES} times"
  fi
  # A public HTTP listener would serve the same hostnames in plaintext and
  # without the certificate, next to the HTTPS sites.
  if ! is_loopback_host "$(bind_host_of "${HTTP_BIND}")"; then
    die "--http-bind must be a loopback address with --auto-https (default ${DEFAULT_AUTO_HTTPS_HTTP_BIND}): the HTTPS sites must be the only way in"
  fi
  # That listener routes by hostname and is not a tunnel port: no owner could
  # ever share it, so a managed proxy site pointing at it would never work.
  local entry
  for entry in ${HTTPS_PROXIES[@]+"${HTTPS_PROXIES[@]}"}; do
    if (( 10#${entry##*:} == 10#$(extract_port_from_addr "${HTTP_BIND}") )); then
      die "--https-proxy ${entry} points at the automatic HTTPS listener (--http-bind ${HTTP_BIND}), which is not a tunnel port; choose a different tunnel port or bind"
    fi
  done
}

# --https-proxy enables invites by default; explicit flags override and
# --no-invites opts out.
resolve_invite_settings() {
  if [[ "${NO_INVITES}" -eq 1 ]]; then
    if [[ -n "${STATUS_BIND}${INVITE_BIND}${INVITE_PUBLIC_URL}" ]]; then
      die "--no-invites cannot be combined with --status-bind, --invite-bind or --invite-public-url"
    fi
    return 0
  fi
  if [[ ${#HTTPS_PROXIES[@]} -gt 0 && -z "${INVITE_PUBLIC_URL}" ]]; then
    INVITE_PUBLIC_URL="https://${HTTPS_PROXIES[0]%:*}"
  fi
  if [[ -n "${INVITE_PUBLIC_URL}" ]]; then
    validate_invite_public_url "${INVITE_PUBLIC_URL}"
    [[ -n "${INVITE_BIND}" ]] || INVITE_BIND="${DEFAULT_INVITE_BIND}"
  fi
  if [[ -n "${INVITE_BIND}" ]]; then
    [[ -n "${STATUS_BIND}" ]] || STATUS_BIND="${DEFAULT_STATUS_BIND}"
    validate_socket_addr "--invite-bind" "${INVITE_BIND}"
    # Redemption hands out the tunnel token, so it must only ever be reached
    # through the HTTPS reverse proxy on this machine, never in plaintext.
    if ! is_loopback_host "$(bind_host_of "${INVITE_BIND}")"; then
      die "--invite-bind must be a loopback address (e.g. ${DEFAULT_INVITE_BIND}); expose invites through an HTTPS reverse proxy on this server"
    fi
  fi
  if [[ -n "${STATUS_BIND}" ]]; then
    validate_socket_addr "--status-bind" "${STATUS_BIND}"
    if ! is_loopback_host "$(bind_host_of "${STATUS_BIND}")"; then
      die "--status-bind must be a loopback address (e.g. ${DEFAULT_STATUS_BIND}): the admin API authenticates with the tunnel token"
    fi
  fi
  local -a binds=()
  local addr other
  for addr in "${HTTP_BIND}" "${TLS_BIND}" "${STATUS_BIND}" "${INVITE_BIND}"; do
    [[ -n "${addr}" ]] || continue
    if [[ ${#binds[@]} -gt 0 ]]; then
      for other in "${binds[@]}"; do
        [[ "${other}" != "${addr}" ]] || die "--http-bind, --tls-bind, --status-bind and --invite-bind must use distinct addresses (${addr} is used twice)"
      done
    fi
    binds+=("${addr}")
  done
  reject_proxy_upstream_conflicts
}

# A managed proxy forwards every request for its host to 127.0.0.1:<port>.
# Pointing it at the admin API or the invite endpoint would publish them
# through the proxy's catch-all route, so such upstreams are refused before
# any proxy or service configuration is touched.
reject_proxy_upstream_conflicts() {
  [[ ${#HTTPS_PROXIES[@]} -gt 0 ]] || return 0
  local entry port addr name
  for entry in "${HTTPS_PROXIES[@]}"; do
    port="${entry##*:}"
    for name in status invite; do
      if [[ "${name}" == "status" ]]; then
        addr="${STATUS_BIND}"
      else
        addr="${INVITE_BIND}"
      fi
      [[ -n "${addr}" ]] || continue
      if (( 10#${port} == 10#$(extract_port_from_addr "${addr}") )); then
        die "--https-proxy ${entry} would publish the ${name} listener (--${name}-bind ${addr}) through the proxy; choose a different tunnel port or bind"
      fi
    done
  done
}

VERSION_RE='^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z-]+)*$'

validate_version() {
  local value="$1"
  reject_unsafe_chars "--version" "${value}"
  if [[ "${value}" == "latest" ]]; then
    return 0
  fi
  local tag
  tag="$(normalize_tag "${value}")"
  if [[ ! "${tag}" =~ ${VERSION_RE} ]]; then
    die "Invalid --version format: ${value}"
  fi
}

normalize_tag() {
  local value="$1"
  if [[ "${value}" != v* ]]; then
    value="v${value}"
  fi
  printf '%s' "${value}"
}

# Same rule as `careless-tunnel invite --repo`: owner/name using A-Z a-z 0-9
# . _ - where neither part is `.` or `..`.
validate_repo() {
  local value="$1"
  reject_unsafe_chars "--repo" "${value}"
  if [[ ${#value} -gt 200 || ! "${value}" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
    die "Invalid --repo format (expected owner/name): ${value}"
  fi
  local owner="${value%%/*}"
  local name="${value#*/}"
  case "${owner}" in
    .|..) die "Invalid --repo owner (must not be . or ..): ${value}" ;;
  esac
  case "${name}" in
    .|..) die "Invalid --repo name (must not be . or ..): ${value}" ;;
  esac
}

validate_release_base_url() {
  if [[ -z "${RELEASE_BASE_URL}" ]]; then
    return 0
  fi
  reject_unsafe_chars "CARELESS_RELEASE_BASE_URL" "${RELEASE_BASE_URL}" quiet
  case "${RELEASE_BASE_URL}" in
    https://*|file://*) ;;
    *) die "CARELESS_RELEASE_BASE_URL must start with https:// (or file:// for local mirrors)" ;;
  esac
  # The URL is logged, so it must never carry credentials (user:password@host)
  # or a (possibly signed) query string; error messages never echo it.
  if [[ "${RELEASE_BASE_URL}" == *@* ]]; then
    die "CARELESS_RELEASE_BASE_URL must not contain credentials; use a ~/.netrc file for authenticated mirrors"
  fi
  if [[ "${RELEASE_BASE_URL}" == *[?#[:space:]]* ]]; then
    die "CARELESS_RELEASE_BASE_URL must be a plain base URL without whitespace, a query or a fragment"
  fi
}

# One validation rule for every token source (environment, --token-file,
# generated, interactive). The value itself is never echoed.
validate_token() {
  local label="$1"
  local value="$2"
  local alphabet_re='^[A-Za-z0-9._~+/=:@,-]+$'
  if [[ ! "${value}" =~ ${alphabet_re} ]]; then
    die "${label} must be a single line of printable ASCII without whitespace, quotes or shell metacharacters (allowed: A-Z a-z 0-9 . _ ~ + / = : @ , -)"
  fi
  if (( ${#value} < TOKEN_MIN_BYTES )); then
    die "${label} must be at least ${TOKEN_MIN_BYTES} bytes"
  fi
  if (( ${#value} > TOKEN_MAX_BYTES )); then
    die "${label} must be at most ${TOKEN_MAX_BYTES} bytes"
  fi
}

# Reads exactly one token line (raw value or CARELESS_TUNNEL_TOKEN=<value>);
# blank lines and `#` comments are ignored. Sets TOKEN_VALUE.
read_token_file() {
  local path="$1"
  [[ -f "${path}" && -r "${path}" ]] || die "Cannot read token file: ${path}"
  local size
  size="$(wc -c < "${path}" | tr -d '[:space:]')"
  if [[ ! "${size}" =~ ^[0-9]+$ ]] || (( size > TOKEN_FILE_MAX_BYTES )); then
    die "Token file ${path} is too large"
  fi
  local entry found="" count=0
  while IFS= read -r entry || [[ -n "${entry}" ]]; do
    entry="${entry%$'\r'}"
    if [[ -z "${entry}" || "${entry}" == \#* ]]; then
      continue
    fi
    count=$((count + 1))
    found="${entry}"
  done < "${path}"
  if (( count != 1 )); then
    die "Token file ${path} must contain exactly one token line"
  fi
  found="${found#CARELESS_TUNNEL_TOKEN=}"
  validate_token "Token in ${path}" "${found}"
  TOKEN_VALUE="${found}"
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --role)
        [[ $# -ge 2 ]] || die "--role requires a value"
        ROLE="$2"
        shift 2
        ;;
      --version)
        [[ $# -ge 2 ]] || die "--version requires a value"
        VERSION="$2"
        shift 2
        ;;
      --repo)
        [[ $# -ge 2 ]] || die "--repo requires a value"
        REPO="$2"
        shift 2
        ;;
      --bind)
        [[ $# -ge 2 ]] || die "--bind requires a value"
        BIND="$2"
        shift 2
        ;;
      --domain)
        [[ $# -ge 2 ]] || die "--domain requires a value"
        validate_hostname "--domain" "$2"
        DOMAINS+=("${2%.}")
        ENABLE_DOMAINS=1
        shift 2
        ;;
      --enable-domains)
        ENABLE_DOMAINS=1
        shift
        ;;
      --http-bind)
        [[ $# -ge 2 ]] || die "--http-bind requires a value"
        HTTP_BIND="$2"
        shift 2
        ;;
      --tls-bind)
        [[ $# -ge 2 ]] || die "--tls-bind requires a value"
        TLS_BIND="$2"
        shift 2
        ;;
      --https-proxy)
        [[ $# -ge 2 ]] || die "--https-proxy requires a value"
        validate_https_proxy "$2"
        HTTPS_PROXIES+=("$2")
        shift 2
        ;;
      --auto-https)
        [[ $# -ge 2 ]] || die "--auto-https requires a value"
        add_auto_https_domain "$2"
        shift 2
        ;;
      --public-address)
        [[ $# -ge 2 ]] || die "--public-address requires a value"
        add_public_address "$2"
        shift 2
        ;;
      --proxy-body-limit)
        [[ $# -ge 2 ]] || die "--proxy-body-limit requires a value"
        validate_body_limit "$2"
        PROXY_BODY_LIMIT="$2"
        shift 2
        ;;
      --allow-low-ports)
        ALLOW_LOW_PORTS=1
        shift
        ;;
      --ufw)
        ENABLE_UFW=1
        shift
        ;;
      --rotate-token)
        ROTATE_TOKEN=1
        shift
        ;;
      --status-bind)
        [[ $# -ge 2 ]] || die "--status-bind requires a value"
        STATUS_BIND="$2"
        shift 2
        ;;
      --invite-bind)
        [[ $# -ge 2 ]] || die "--invite-bind requires a value"
        INVITE_BIND="$2"
        shift 2
        ;;
      --invite-public-url)
        [[ $# -ge 2 ]] || die "--invite-public-url requires a value"
        INVITE_PUBLIC_URL="$2"
        shift 2
        ;;
      --no-invites)
        NO_INVITES=1
        shift
        ;;
      --token-file)
        [[ $# -ge 2 ]] || die "--token-file requires a value"
        reject_unsafe_chars "--token-file" "$2"
        TOKEN_FILE="$2"
        shift 2
        ;;
      --server)
        [[ $# -ge 2 ]] || die "--server requires a value"
        SERVER_ADDR="$2"
        shift 2
        ;;
      --expose)
        [[ $# -ge 2 ]] || die "--expose requires a value"
        EXPOSE_SPECS="$2"
        shift 2
        ;;
      --target-ip)
        [[ $# -ge 2 ]] || die "--target-ip requires a value"
        TARGET_IP="$2"
        shift 2
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --uninstall)
        UNINSTALL=1
        shift
        ;;
      --purge)
        UNINSTALL=1
        PURGE=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "Unknown option: $1 (use --help for usage)"
        ;;
    esac
  done
}

detect_target() {
  local arch="${CARELESS_ARCH:-$(uname -m)}"
  case "${arch}" in
    x86_64|amd64)
      printf 'x86_64-unknown-linux-gnu'
      ;;
    aarch64|arm64)
      printf 'aarch64-unknown-linux-gnu'
      ;;
    *)
      die "Unsupported CPU architecture: ${arch} (supported: x86_64, aarch64)"
      ;;
  esac
}

# Release binaries are Linux ELF executables managed by systemd.
require_linux() {
  local os
  if [[ -n "${INSTALL_ROOT}" ]]; then
    os="${CARELESS_OS:-Linux}"
  else
    os="$(uname -s)"
  fi
  if [[ "${os}" != "Linux" ]]; then
    die "install.sh installs Linux release binaries and systemd units; detected OS '${os}'. Build from source on other platforms."
  fi
}

require_systemd() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    return 0
  fi
  if sys_cmd_available systemctl; then
    return 0
  fi
  if [[ -n "${INSTALL_ROOT}" ]]; then
    log "systemctl not mocked under CARELESS_INSTALL_ROOT; service management will be skipped"
    return 0
  fi
  die "systemctl is required to manage the careless-tunnel systemd service"
}

require_root_if_needed() {
  if [[ "${DRY_RUN}" -eq 1 || -n "${INSTALL_ROOT}" ]]; then
    return 0
  fi
  if [[ "$(id -u)" -ne 0 ]]; then
    die "This installer must be run as root (try: sudo bash ...)"
  fi
}

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print $1}'
  else
    die "Neither sha256sum nor shasum is available for checksum verification"
  fi
}

url_is_github() {
  [[ "$1" == https://github.com/* || "$1" == https://api.github.com/* ]]
}

# Writes the GitHub bearer header into a 0600 curl config inside the 0700 temp
# directory so the credential never appears in any process argv.
write_github_auth_config() {
  if [[ -n "${GITHUB_CURL_CFG}" ]]; then
    return 0
  fi
  if [[ ! "${GITHUB_TOKEN}" =~ ^[A-Za-z0-9_.-]+$ ]]; then
    die "GITHUB_TOKEN contains unexpected characters; refusing to use it"
  fi
  ensure_tmp_dir
  GITHUB_CURL_CFG="${TMP_DIR}/github-auth.curlrc"
  (
    umask 077
    printf 'header = "Authorization: Bearer %s"\n' "${GITHUB_TOKEN}" > "${GITHUB_CURL_CFG}"
  )
  chmod 0600 "${GITHUB_CURL_CFG}"
}

# download_file <url> <dest> [max-bytes]: the size limit is enforced by curl
# while streaming and checked again afterwards.
download_file() {
  local url="$1"
  local dest="$2"
  local max_bytes="${3:-${MAX_ARCHIVE_BYTES}}"
  local -a curl_args=(--fail --silent --show-error --location --max-time 300 --max-filesize "${max_bytes}")
  case "${url}" in
    https://*) curl_args+=(--proto '=https' --proto-redir '=https' --tlsv1.2) ;;
    file://*) ;;
    *) die "Refusing to download from a non-HTTPS URL: ${url}" ;;
  esac
  # Credentials only ever go to GitHub itself. curl drops this custom header
  # when GitHub redirects the download to another host.
  if [[ -n "${GITHUB_TOKEN:-}" ]] && url_is_github "${url}"; then
    write_github_auth_config
    curl_args+=(-K "${GITHUB_CURL_CFG}")
  fi
  if ! curl "${curl_args[@]}" --output "${dest}" "${url}"; then
    die "Failed to download: ${url}"
  fi
  local size
  size="$(wc -c < "${dest}" | tr -d '[:space:]')"
  if [[ ! "${size}" =~ ^[0-9]+$ ]] || (( size > max_bytes )); then
    die "Download is larger than expected: ${url}"
  fi
}

# Parses a SHA256SUMS manifest into MANIFEST_SHAS / MANIFEST_NAMES. Every
# non-empty line must be `<64 hex>  [./|*]<basename>`.
load_manifest() {
  local file="$1"
  local re='^([0-9A-Fa-f]{64})[[:space:]]+[*]?([.]/)?([A-Za-z0-9._+-]+)$'
  local line count=0
  MANIFEST_SHAS=()
  MANIFEST_NAMES=()
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    if [[ -z "${line}" ]]; then
      continue
    fi
    count=$((count + 1))
    if (( count > 1000 )); then
      die "SHA256SUMS has too many entries"
    fi
    if [[ "${line}" =~ ${re} ]]; then
      MANIFEST_SHAS+=("${BASH_REMATCH[1]}")
      MANIFEST_NAMES+=("${BASH_REMATCH[3]}")
    else
      die "SHA256SUMS contains a malformed line; refusing to continue"
    fi
  done < "${file}"
  if [[ ${#MANIFEST_NAMES[@]} -eq 0 ]]; then
    die "SHA256SUMS is empty"
  fi
}

# For --version latest: exactly one archive for this target must be listed.
RESOLVED_LATEST_TAG=""
resolve_latest_tag_from_manifest() {
  local target="$1"
  local suffix="-${target}.tar.gz"
  local i name tag count=0
  RESOLVED_LATEST_TAG=""
  for ((i = 0; i < ${#MANIFEST_NAMES[@]}; i++)); do
    name="${MANIFEST_NAMES[i]}"
    if [[ "${name}" == careless-tunnel-*"${suffix}" ]]; then
      tag="${name#careless-tunnel-}"
      tag="${tag%"${suffix}"}"
      if [[ "${tag}" =~ ${VERSION_RE} ]]; then
        count=$((count + 1))
        RESOLVED_LATEST_TAG="${tag}"
      fi
    fi
  done
  if (( count != 1 )); then
    die "Expected exactly one careless-tunnel-v<version>-${target}.tar.gz entry in the latest SHA256SUMS, found ${count}"
  fi
}

# Requires exactly one manifest entry for the exact archive basename.
EXPECTED_ARCHIVE_SHA=""
select_exact_manifest_entry() {
  local expected_name="$1"
  local i count=0
  EXPECTED_ARCHIVE_SHA=""
  for ((i = 0; i < ${#MANIFEST_NAMES[@]}; i++)); do
    if [[ "${MANIFEST_NAMES[i]}" == "${expected_name}" ]]; then
      count=$((count + 1))
      EXPECTED_ARCHIVE_SHA="${MANIFEST_SHAS[i]}"
    fi
  done
  if (( count != 1 )); then
    die "Expected exactly one SHA256SUMS entry for ${expected_name}, found ${count}"
  fi
}

refuse_archive() {
  die "Refusing to install from archive $1: $2"
}

# bounded_listing <archive> <output> <tar flags>: writes at most
# MAX_ARCHIVE_MEMBERS + 1 listing lines. Fails when tar fails on a listing
# that was not cut short (a cut-short listing is refused by the member count).
bounded_listing() {
  local archive="$1"
  local output="$2"
  local flags="$3"
  local limit=$((MAX_ARCHIVE_MEMBERS + 1))
  local tar_rc=0 lines
  set +o pipefail
  tar "${flags}" "${archive}" 2>/dev/null | head -n "${limit}" > "${output}"
  tar_rc="${PIPESTATUS[0]}"
  set -o pipefail
  lines="$(wc -l < "${output}" | tr -d '[:space:]')"
  if [[ "${tar_rc}" != "0" ]] && (( lines < limit )); then
    return 1
  fi
  return 0
}

# Inspects every member before anything is extracted, then streams only the
# single regular `<pkg>/careless-tunnel` member into a fresh staging file.
install_binary_from_archive() {
  local archive="$1"
  local pkg="$2"
  local bin_path="$3"
  local archive_label="${pkg}.tar.gz"
  local names_file="${TMP_DIR}/members.txt"
  local verbose_file="${TMP_DIR}/members-verbose.txt"

  # Listings stop after MAX_ARCHIVE_MEMBERS + 1 lines, so an archive with a
  # huge member table is refused without materializing it.
  bounded_listing "${archive}" "${names_file}" -tzf \
    || refuse_archive "${archive_label}" "cannot list archive members"
  bounded_listing "${archive}" "${verbose_file}" -tvzf \
    || refuse_archive "${archive_label}" "cannot list archive member types"

  local -a names=()
  local -a types=()
  local line
  while IFS= read -r line || [[ -n "${line}" ]]; do
    names+=("${line}")
  done < "${names_file}"
  while IFS= read -r line || [[ -n "${line}" ]]; do
    types+=("${line:0:1}")
  done < "${verbose_file}"

  if [[ ${#names[@]} -eq 0 ]]; then
    refuse_archive "${archive_label}" "archive is empty"
  fi
  if [[ ${#names[@]} -ne ${#types[@]} ]]; then
    refuse_archive "${archive_label}" "inconsistent member listing"
  fi
  if (( ${#names[@]} > MAX_ARCHIVE_MEMBERS )); then
    refuse_archive "${archive_label}" "too many members"
  fi

  local seen=$'\n'
  local binary_member=""
  local binary_count=0
  local i name type norm
  for ((i = 0; i < ${#names[@]}; i++)); do
    name="${names[i]}"
    type="${types[i]}"
    if [[ -z "${name}" ]]; then
      refuse_archive "${archive_label}" "empty member name"
    fi
    # Only regular files and directories: no links, devices or FIFOs.
    case "${type}" in
      -|d) ;;
      *) refuse_archive "${archive_label}" "member '${name}' has an unsupported type" ;;
    esac
    if [[ "${name}" == /* ]]; then
      refuse_archive "${archive_label}" "absolute member path '${name}'"
    fi
    norm="${name#./}"
    norm="${norm%/}"
    case "/${norm}/" in
      */../*|*/./*|*//*)
        refuse_archive "${archive_label}" "path traversal in member '${name}'"
        ;;
    esac
    if [[ "${seen}" == *$'\n'"${norm}"$'\n'* ]]; then
      refuse_archive "${archive_label}" "duplicate member '${name}'"
    fi
    seen+="${norm}"$'\n'
    case "${norm}" in
      "${pkg}")
        if [[ "${type}" != "d" ]]; then
          refuse_archive "${archive_label}" "member '${name}' is not a directory"
        fi
        ;;
      "${pkg}/careless-tunnel")
        if [[ "${type}" != "-" ]]; then
          refuse_archive "${archive_label}" "member '${name}' is not a regular file"
        fi
        binary_member="${name}"
        binary_count=$((binary_count + 1))
        ;;
      "${pkg}/README.md"|"${pkg}/LICENSE"|"${pkg}/THIRD_PARTY_NOTICES.txt")
        if [[ "${type}" != "-" ]]; then
          refuse_archive "${archive_label}" "member '${name}' is not a regular file"
        fi
        ;;
      *)
        refuse_archive "${archive_label}" "unexpected member '${name}'"
        ;;
    esac
  done
  if (( binary_count != 1 )); then
    refuse_archive "${archive_label}" "expected exactly one ${pkg}/careless-tunnel member"
  fi

  local stage_dir="${TMP_DIR}/stage"
  rm -rf "${stage_dir}"
  mkdir -m 0700 "${stage_dir}"
  local staged="${stage_dir}/careless-tunnel"
  # At most MAX_BINARY_BYTES + 1 bytes are ever written, so an oversized (or
  # decompression-bomb) member is refused while it streams.
  local tar_rc=0 old_umask
  old_umask="$(umask)"
  umask 077
  set +o pipefail
  tar -xOzf "${archive}" "${binary_member}" 2>/dev/null \
    | head -c "$((MAX_BINARY_BYTES + 1))" > "${staged}"
  tar_rc="${PIPESTATUS[0]}"
  set -o pipefail
  umask "${old_umask}"
  local size
  size="$(wc -c < "${staged}" | tr -d '[:space:]')"
  if [[ ! "${size}" =~ ^[0-9]+$ ]] || (( size == 0 || size > MAX_BINARY_BYTES )); then
    refuse_archive "${archive_label}" "binary has an unexpected size"
  fi
  if [[ "${tar_rc}" != "0" ]]; then
    refuse_archive "${archive_label}" "could not extract ${binary_member}"
  fi
  chmod 0755 "${staged}"

  local bin_dir
  bin_dir="$(dirname "${bin_path}")"
  mkdir -p "${bin_dir}"
  local tmp_bin="${bin_dir}/.careless-tunnel.tmp.$$"
  rm -f "${tmp_bin}"
  install -m 0755 "${staged}" "${tmp_bin}"
  mv -f "${tmp_bin}" "${bin_path}"
  log "Installed binary to ${bin_path}"
}

# The owner unit always passes --config (dashboard mappings), which releases
# before v0.3.0 do not understand; refuse them before anything is replaced.
require_owner_capable_release() {
  local tag="$1"
  [[ "${ROLE}" == "owner" ]] || return 0
  if [[ ! "${tag}" =~ ^v([0-9]+)\.([0-9]+)\. ]]; then
    die "Cannot determine the release version of ${tag}"
  fi
  local major="${BASH_REMATCH[1]}"
  local minor="${BASH_REMATCH[2]}"
  if (( 10#${major} == 0 && 10#${minor} < MIN_OWNER_MINOR_VERSION )); then
    die "The owner role needs careless-tunnel v0.${MIN_OWNER_MINOR_VERSION}.0 or newer (its service loads the dashboard mappings with --config); ${tag} is too old"
  fi
}

fetch_and_install_binary() {
  local target="$1"
  local bin_path="$2"
  local base_url="${RELEASE_BASE_URL:-https://github.com/${REPO}/releases}"
  base_url="${base_url%/}"

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ "${VERSION}" == "latest" ]]; then
      log "[dry-run] Would resolve the exact release tag from ${base_url}/latest/download/SHA256SUMS"
    else
      RESOLVED_TAG="$(normalize_tag "${VERSION}")"
      require_owner_capable_release "${RESOLVED_TAG}"
    fi
    log "[dry-run] Would download ${base_url}/download/${RESOLVED_TAG:-<tag>}/SHA256SUMS and careless-tunnel-${RESOLVED_TAG:-<tag>}-${target}.tar.gz"
    log "[dry-run] Would verify SHA-256, inspect archive members and install ${bin_path}"
    return 0
  fi

  command -v curl >/dev/null 2>&1 || die "curl is required to download release artifacts"
  command -v tar >/dev/null 2>&1 || die "tar is required to inspect release archives"
  ensure_tmp_dir

  local tag
  local latest_sums_digest=""
  if [[ "${VERSION}" == "latest" ]]; then
    local latest_sums="${TMP_DIR}/SHA256SUMS.latest"
    log "Resolving latest release from ${base_url}/latest/download/SHA256SUMS"
    download_file "${base_url}/latest/download/SHA256SUMS" "${latest_sums}" "${MAX_MANIFEST_BYTES}"
    load_manifest "${latest_sums}"
    resolve_latest_tag_from_manifest "${target}"
    tag="${RESOLVED_LATEST_TAG}"
    latest_sums_digest="$(compute_sha256 "${latest_sums}")"
    log "Latest release resolved to ${tag}"
  else
    tag="$(normalize_tag "${VERSION}")"
  fi

  require_owner_capable_release "${tag}"

  local tag_prefix="${base_url}/download/${tag}"
  local sums_file="${TMP_DIR}/SHA256SUMS"
  log "Downloading SHA256SUMS for ${tag}"
  download_file "${tag_prefix}/SHA256SUMS" "${sums_file}" "${MAX_MANIFEST_BYTES}"
  if [[ -n "${latest_sums_digest}" ]]; then
    if [[ "$(compute_sha256 "${sums_file}")" != "${latest_sums_digest}" ]]; then
      die "SHA256SUMS for ${tag} differs from the latest manifest (release changed during install); retry"
    fi
  fi
  load_manifest "${sums_file}"

  local pkg="careless-tunnel-${tag}-${target}"
  local archive_name="${pkg}.tar.gz"
  select_exact_manifest_entry "${archive_name}"
  local expected_sha="${EXPECTED_ARCHIVE_SHA}"

  local archive_path="${TMP_DIR}/${archive_name}"
  log "Downloading ${archive_name}"
  download_file "${tag_prefix}/${archive_name}" "${archive_path}"

  local actual_sha actual_lc expected_lc
  actual_sha="$(compute_sha256 "${archive_path}")"
  actual_lc="$(printf '%s' "${actual_sha}" | tr '[:upper:]' '[:lower:]')"
  expected_lc="$(printf '%s' "${expected_sha}" | tr '[:upper:]' '[:lower:]')"
  if [[ "${actual_lc}" != "${expected_lc}" ]]; then
    die "SHA-256 mismatch for ${archive_name}! Expected ${expected_lc}, got ${actual_lc}"
  fi
  log "SHA-256 verified for ${archive_name}"

  install_binary_from_archive "${archive_path}" "${pkg}" "${bin_path}"
  RESOLVED_TAG="${tag}"
}

service_user_exists() {
  id "${SERVICE_USER}" >/dev/null 2>&1
}

ensure_service_user() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would ensure system user '${SERVICE_USER}' exists"
    return 0
  fi
  if service_user_exists; then
    return 0
  fi
  if sys_cmd_available useradd; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}" \
      || die "useradd failed to create system user '${SERVICE_USER}'"
    log "Created system user '${SERVICE_USER}'"
  elif [[ -n "${INSTALL_ROOT}" ]]; then
    log "Skipping system user creation under custom CARELESS_INSTALL_ROOT"
  else
    die "useradd not found; cannot create system user '${SERVICE_USER}'"
  fi
}

# chown -h never follows a symlink. Under CARELESS_INSTALL_ROOT (tests) only a
# mocked chown from CARELESS_MOCK_BIN is ever run.
maybe_chown() {
  local owner_group="$1"
  local target_path="$2"
  if [[ "${SKIP_CHOWN}" == "1" ]]; then
    return 0
  fi
  if [[ -n "${INSTALL_ROOT}" ]] && ! sys_cmd_available chown; then
    return 0
  fi
  chown -h "${owner_group}" "${target_path}"
}

write_token_env_file() {
  local config_dir="$1"
  local env_file="$2"
  local token_value="$3"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would store the token in ${env_file} (mode 0600, root:root)"
    return 0
  fi
  mkdir -p "${config_dir}"
  chmod 0750 "${config_dir}"
  maybe_chown "root:${SERVICE_USER}" "${config_dir}"

  # systemd (PID 1, root) reads EnvironmentFile= before dropping privileges,
  # and `sudo careless-tunnel invite` reads it as root, so the token stays
  # root-only.
  local tmp_env="${config_dir}/.tunnel.env.tmp.$$"
  rm -f "${tmp_env}"
  (
    umask 077
    printf 'CARELESS_TUNNEL_TOKEN=%s\n' "${token_value}" > "${tmp_env}"
  )
  chmod 0600 "${tmp_env}"
  maybe_chown "root:root" "${tmp_env}"
  mv -f "${tmp_env}" "${env_file}"
}

# Every role on a machine shares tunnel.env. Giving the owner a different token
# while a server or monitor is installed here would silently replace that
# role's token, so it is refused. The tokens are compared, never printed.
guard_shared_token() {
  local env_file="$1"
  [[ -n "${TOKEN_VALUE}" && -f "${env_file}" && ! -L "${env_file}" ]] || return 0
  local unit_dir="${INSTALL_ROOT}/etc/systemd/system"
  local role others=""
  for role in "${ALL_ROLES[@]}"; do
    if [[ "${role}" != "${ROLE}" && -f "${unit_dir}/careless-tunnel-${role}.service" ]]; then
      others+="${others:+ and }${role}"
    fi
  done
  [[ -n "${others}" ]] || return 0
  local line current=""
  while IFS= read -r line || [[ -n "${line}" ]]; do
    if [[ "${line}" == CARELESS_TUNNEL_TOKEN=* ]]; then
      current="${line#CARELESS_TUNNEL_TOKEN=}"
      current="${current%$'\r'}"
      break
    fi
  done < "${env_file}"
  if [[ "${current}" != "${TOKEN_VALUE}" ]]; then
    die "${env_file} holds the token of the careless-tunnel ${others} installed on this machine and the new token differs; use the same token, or uninstall the ${others} first"
  fi
}

# A token file preserved from an older install (0640 root:careless-tunnel) is
# tightened to the current 0600 root:root. Symlinks are never followed.
tighten_token_env_file() {
  local env_file="$1"
  if [[ "${DRY_RUN}" -eq 1 || -L "${env_file}" || ! -f "${env_file}" ]]; then
    return 0
  fi
  chmod 0600 "${env_file}"
  maybe_chown "root:root" "${env_file}"
}

# Seeds the owner's dashboard mappings file from --expose, in the format the
# owner itself writes. Only a first install writes it: afterwards the file
# belongs to the owner, which saves every dashboard edit there, so upgrades,
# --rotate-token re-installs and other re-runs keep those edits. Specs were
# validated by validate_expose_specs and contain no JSON metacharacters.
#
# The state directory is owned by the service user once the unit has run, and
# root must never write or chown inside a directory another user can
# rearrange. So it is reclaimed as root:root 0700 first and the file is staged
# there; the staged file is handed to the service user before the rename and
# the directory last. That works on every systemd version (before v247,
# StateDirectory= did not chown existing contents recursively).
seed_owner_mappings() {
  local state_dir="$1"
  local mappings_file="$2"
  local -a items=()
  read -r -a items <<< "${EXPOSE_SPECS}"
  if [[ -e "${mappings_file}" || -L "${mappings_file}" ]]; then
    MAPPINGS_KEPT=1
    log "Keeping the existing dashboard mappings in ${mappings_file} (--expose only seeds a new install)"
    return 0
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would save the initial mappings to ${mappings_file} (mode 0600, owned by ${SERVICE_USER})"
    return 0
  fi
  if [[ -L "${state_dir}" ]]; then
    die "${state_dir} is a symbolic link; refusing to write the owner's mappings through it"
  fi
  mkdir -p "${state_dir}"
  maybe_chown "root:root" "${state_dir}"
  chmod 0700 "${state_dir}"

  local json item separator=""
  json=$'{\n  "version": 1,\n  "mappings": ['
  for item in "${items[@]}"; do
    json+="${separator}"$'\n    {\n      "spec": "'"${item}"$'"\n    }'
    separator=","
  done
  json+=$'\n  ]\n}'
  local tmp_file="${state_dir}/.mappings.json.tmp.$$"
  rm -f "${tmp_file}"
  (
    umask 077
    printf '%s\n' "${json}" > "${tmp_file}"
  )
  chmod 0600 "${tmp_file}"
  if service_user_exists; then
    maybe_chown "${SERVICE_USER}:${SERVICE_USER}" "${tmp_file}"
  fi
  mv -f "${tmp_file}" "${mappings_file}"
  if service_user_exists; then
    maybe_chown "${SERVICE_USER}:${SERVICE_USER}" "${state_dir}"
  fi
  log "Saved the initial mappings to ${mappings_file}"
}

# The last thing an owner install prints, so the dashboard cannot be missed.
print_dashboard_banner() {
  local url="$1"
  printf '\n================================================================\n'
  printf '  careless-tunnel is installed and running!\n'
  printf '\n'
  printf '  Open this URL in your browser to view & manage domains/ports:\n'
  printf '    %s\n' "${url}"
  printf '================================================================\n'
}

print_headless_banner() {
  printf '\n================================================================\n'
  printf '  careless-tunnel is installed and running, but its dashboard\n'
  printf '  did not start (the owner runs headless; tunnels still work).\n'
  printf '\n'
  printf '  See why with:\n'
  printf '    sudo journalctl -u careless-tunnel-owner -n 50\n'
  printf '================================================================\n'
}

# The owner writes the dashboard URL it actually serves (or `headless`) to
# dashboard.url once its web UI is up. Sets DASHBOARD_STATUS to url, headless
# or none and REPORTED_DASHBOARD_URL. Only loopback http URLs are accepted;
# the file is never followed through a symlink and is read bounded.
DASHBOARD_STATUS="none"
REPORTED_DASHBOARD_URL=""
read_dashboard_status() {
  local file="$1"
  [[ -f "${file}" && ! -L "${file}" ]] || return 1
  local content
  content="$(head -c 256 -- "${file}" 2>/dev/null)" || return 1
  content="${content%%$'\n'*}"
  content="${content%$'\r'}"
  if [[ "${content}" == "headless" ]]; then
    DASHBOARD_STATUS="headless"
    return 0
  fi
  if [[ "${content}" =~ ^http://(127\.[0-9.]+|localhost|\[::1\]):[0-9]{1,5}$ ]]; then
    DASHBOARD_STATUS="url"
    REPORTED_DASHBOARD_URL="${content}"
    return 0
  fi
  return 1
}

wait_for_dashboard() {
  local file="$1"
  local wait_secs="${CARELESS_DASHBOARD_WAIT_SECS:-15}"
  if [[ ! "${wait_secs}" =~ ^[0-9]{1,3}$ ]]; then
    wait_secs=15
  fi
  wait_secs=$((10#${wait_secs}))
  local waited=0
  while :; do
    if read_dashboard_status "${file}"; then
      return 0
    fi
    (( waited < wait_secs )) || return 0
    sleep 1
    waited=$((waited + 1))
  done
}

# Writes a unit through a temp file + rename so a half-written unit is never
# visible to systemd.
write_unit_file() {
  local unit_path="$1"
  local content="$2"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would write systemd unit ${unit_path}"
    return 0
  fi
  local unit_dir
  unit_dir="$(dirname "${unit_path}")"
  mkdir -p "${unit_dir}"
  local tmp_unit="${unit_path}.tmp.$$"
  rm -f "${tmp_unit}"
  printf '%s\n' "${content}" > "${tmp_unit}"
  chmod 0644 "${tmp_unit}"
  mv -f "${tmp_unit}" "${unit_path}"
  log "Wrote systemd unit ${unit_path}"
}

add_ufw_rule() {
  local rule="$1"
  local existing
  if [[ ${#UFW_RULES[@]} -gt 0 ]]; then
    for existing in "${UFW_RULES[@]}"; do
      if [[ "${existing}" == "${rule}" ]]; then
        return 0
      fi
    done
  fi
  UFW_RULES+=("${rule}")
}

add_listener_ufw_rule() {
  local addr="$1"
  local proto="$2"
  if is_loopback_host "$(bind_host_of "${addr}")"; then
    return 0
  fi
  add_ufw_rule "$(extract_port_from_addr "${addr}")/${proto}"
}

# Rules come from the actual non-loopback listeners; 80/443 are added only for
# a configured HTTPS reverse proxy or automatic HTTPS.
collect_ufw_rules() {
  UFW_RULES=()
  add_listener_ufw_rule "${BIND}" udp
  if [[ -n "${HTTP_BIND}" ]]; then
    add_listener_ufw_rule "${HTTP_BIND}" tcp
  fi
  if [[ -n "${TLS_BIND}" ]]; then
    add_listener_ufw_rule "${TLS_BIND}" tcp
  fi
  # The invite listener is loopback-only (resolve_invite_settings enforces it)
  # and is published through the HTTPS proxy, never directly.
  if [[ ${#HTTPS_PROXIES[@]} -gt 0 ]] || auto_https_enabled; then
    add_ufw_rule "80/tcp"
    add_ufw_rule "443/tcp"
  fi
}

configure_ufw_rules() {
  if [[ "${ENABLE_UFW}" -ne 1 ]]; then
    return 0
  fi
  collect_ufw_rules
  if [[ ${#UFW_RULES[@]} -eq 0 ]]; then
    log "No non-loopback listeners; no UFW rules needed"
    return 0
  fi
  local rule
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    for rule in "${UFW_RULES[@]}"; do
      log "[dry-run] Would run ufw allow ${rule}"
    done
    return 0
  fi
  if ! sys_cmd_available ufw; then
    warn "ufw not installed; skipping firewall configuration (open: ${UFW_RULES[*]})"
    return 0
  fi
  for rule in "${UFW_RULES[@]}"; do
    ufw allow "${rule}" || die "ufw allow ${rule} failed"
  done
  log "UFW allows: ${UFW_RULES[*]}"
}

# --https-proxy works with Caddy (preferred when installed) or Nginx + Certbot;
# --auto-https only with Nginx + Certbot, because its helper requests the
# certificates with Certbot and writes Nginx sites.
detect_proxy_backend() {
  PROXY_BACKEND=""
  if [[ ${#HTTPS_PROXIES[@]} -eq 0 ]] && ! auto_https_enabled; then
    return 0
  fi
  local flag="--https-proxy"
  local backends="caddy or nginx + certbot"
  local either="either "
  local alternative=", or install Caddy"
  if auto_https_enabled; then
    flag="--auto-https"
    backends="nginx + certbot"
    either=""
    alternative=""
  fi
  if sys_cmd_available caddy; then
    if auto_https_enabled; then
      die "--auto-https currently needs Nginx + Certbot, but Caddy is installed on this server and is the HTTPS proxy this installer uses when it is present; automatic HTTPS does not support Caddy yet"
    fi
    PROXY_BACKEND="caddy"
  elif sys_cmd_available nginx; then
    if ! sys_cmd_available certbot; then
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        warn "${flag} with nginx requires certbot (python3-certbot-nginx); a real run would fail"
        return 0
      fi
      die "${flag} with nginx requires certbot for Let's Encrypt TLS (install certbot and python3-certbot-nginx${alternative}); refusing to configure an HTTP-only proxy"
    fi
    PROXY_BACKEND="nginx"
  elif [[ "${DRY_RUN}" -eq 1 ]]; then
    warn "${flag} requires ${backends} on the server; a real run would fail"
  else
    die "${flag} requires ${either}${backends} to be installed on the server"
  fi
}

restore_file() {
  local target="$1"
  local backup="$2"
  if [[ -n "${backup}" ]]; then
    cp -p "${backup}" "${target}"
  else
    rm -f "${target}"
  fi
}

caddyfile_has_conf_d_import() {
  local caddyfile="$1"
  [[ -f "${caddyfile}" ]] || return 1
  grep -Eq '^[[:space:]]*import[[:space:]]+(/etc/caddy/)?conf\.d/\*(\.caddy)?[[:space:]]*$' "${caddyfile}"
}

reload_service() {
  local name="$1"
  if ! sys_cmd_available systemctl; then
    log "systemctl unavailable; skipping reload of ${name}"
    return 0
  fi
  systemctl reload "${name}" || systemctl restart "${name}"
}

configure_caddy() {
  local caddy_root="${INSTALL_ROOT}/etc/caddy"
  local caddyfile="${caddy_root}/Caddyfile"
  local conf_dir="${caddy_root}/conf.d"
  local snippet="${conf_dir}/careless-tunnel.caddy"
  local snippet_backup=""
  local caddyfile_backup=""
  local caddyfile_modified=0
  ensure_tmp_dir
  mkdir -p "${conf_dir}"
  if [[ -f "${snippet}" ]]; then
    snippet_backup="${TMP_DIR}/careless-tunnel.caddy.bak"
    cp -p "${snippet}" "${snippet_backup}"
  fi

  local tmp_snippet="${snippet}.tmp.$$"
  local entry host port
  {
    printf '%s\n' "${PROXY_MANAGED_HEADER}"
    for entry in "${HTTPS_PROXIES[@]}"; do
      host="${entry%:*}"
      port="${entry##*:}"
      if proxy_routes_invites "${host}"; then
        # The invite endpoints (/_ct/bootstrap.sh, /_ct/bootstrap.ps1 and
        # POST /_ct/redeem) first; flush_interval -1 disables buffering. Caddy
        # redirects plain HTTP to HTTPS itself, and this site has no log
        # directive, so nothing is access-logged.
        printf '%s {\n' "${host}"
        printf '    handle %s* {\n' "${INVITE_PATH}"
        printf '        reverse_proxy %s {\n' "$(invite_upstream)"
        printf '            flush_interval -1\n'
        printf '        }\n'
        printf '    }\n'
        printf '    handle {\n'
        printf '        reverse_proxy 127.0.0.1:%s\n' "${port}"
        printf '    }\n'
        printf '}\n'
      else
        printf '%s {\n    reverse_proxy 127.0.0.1:%s\n}\n' "${host}" "${port}"
      fi
    done
  } > "${tmp_snippet}"
  chmod 0644 "${tmp_snippet}"
  mv -f "${tmp_snippet}" "${snippet}"

  if ! caddyfile_has_conf_d_import "${caddyfile}"; then
    if [[ -f "${caddyfile}" ]]; then
      caddyfile_backup="${TMP_DIR}/Caddyfile.bak"
      cp -p "${caddyfile}" "${caddyfile_backup}"
    fi
    printf '\n%s\n%s\n' "${CADDY_IMPORT_MARKER}" "${CADDY_IMPORT_LINE}" >> "${caddyfile}"
    chmod 0644 "${caddyfile}"
    caddyfile_modified=1
    log "Added managed '${CADDY_IMPORT_LINE}' to ${caddyfile}"
  fi

  if ! caddy validate --config "${caddyfile}" --adapter caddyfile; then
    restore_file "${snippet}" "${snippet_backup}"
    if [[ "${caddyfile_modified}" -eq 1 ]]; then
      restore_file "${caddyfile}" "${caddyfile_backup}"
    fi
    die "caddy validate rejected the configuration; restored the previous Caddy configuration"
  fi
  if ! reload_service caddy; then
    restore_file "${snippet}" "${snippet_backup}"
    if [[ "${caddyfile_modified}" -eq 1 ]]; then
      restore_file "${caddyfile}" "${caddyfile_backup}"
    fi
    die "Reloading Caddy failed; restored the previous Caddy configuration"
  fi
  log "Configured Caddy HTTPS proxy in ${snippet}"
}

nginx_cert_dir() {
  printf '%s/etc/letsencrypt/live/%s' "${INSTALL_ROOT}" "$1"
}

nginx_has_cert() {
  local dir
  dir="$(nginx_cert_dir "$1")"
  [[ -s "${dir}/fullchain.pem" && -s "${dir}/privkey.pem" ]]
}

# Renders the managed Nginx config. In "bootstrap" mode a host without a
# certificate yet gets an HTTP-only server that answers 404, so nothing is
# proxied in plaintext while certbot's nginx authenticator injects its exact-
# match ACME challenge location. Every other host gets the final config: port
# 80 redirects to HTTPS (inside `location /`, so ACME challenge locations still
# win on renewal) and port 443 terminates TLS with its Let's Encrypt
# certificate. The invite endpoints are never buffered, cached or access-logged.
# --proxy-body-limit raises Nginx's 1m upload limit for the proxied site only;
# the invite endpoints keep their own 4k cap.
render_nginx_conf() {
  local mode="$1"
  local entry host port invite_location
  local body_limit=""
  if [[ -n "${PROXY_BODY_LIMIT}" ]]; then
    body_limit="        client_max_body_size ${PROXY_BODY_LIMIT};
"
  fi
  printf '%s\n' "${PROXY_MANAGED_HEADER}"
  for entry in "${HTTPS_PROXIES[@]}"; do
    host="${entry%:*}"
    port="${entry##*:}"
    if [[ "${mode}" == "bootstrap" ]] && ! nginx_has_cert "${host}"; then
      cat <<EOF
server {
    listen 80;
    server_name ${host};
    location / {
        return 404;
    }
}
EOF
      continue
    fi
    invite_location=""
    if proxy_routes_invites "${host}"; then
      invite_location="    location ^~ ${INVITE_PATH} {
        proxy_pass http://$(invite_upstream);
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_cache off;
        proxy_request_buffering off;
        client_max_body_size 4k;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Proto \$scheme;
        access_log off;
    }
"
    fi
    cat <<EOF
server {
    listen 80;
    server_name ${host};
    location / {
        return 301 https://${host}\$request_uri;
    }
}
server {
    listen 443 ssl;
    server_name ${host};
    ssl_certificate /etc/letsencrypt/live/${host}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${host}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
${invite_location}    location / {
        proxy_pass http://127.0.0.1:${port};
${body_limit}        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
EOF
  done
}

# Writes the rendered config, validates it with nginx -t and reloads Nginx.
# Returns non-zero (leaving the caller to roll back) on any failure.
apply_nginx_conf() {
  local mode="$1"
  local nginx_file="$2"
  local tmp_conf="${nginx_file}.tmp.$$"
  render_nginx_conf "${mode}" > "${tmp_conf}"
  chmod 0644 "${tmp_conf}"
  mv -f "${tmp_conf}" "${nginx_file}"
  if ! nginx -t; then
    warn "nginx -t rejected the ${mode} configuration"
    return 1
  fi
  if ! reload_service nginx; then
    warn "Reloading Nginx with the ${mode} configuration failed"
    return 1
  fi
}

# Two phases: an HTTP-only bootstrap config for hosts without a certificate,
# `certbot certonly --nginx` per host (it never edits the managed file), then
# the final HTTPS config. Any failure restores the previous config.
configure_nginx() {
  local nginx_dir="${INSTALL_ROOT}/etc/nginx/conf.d"
  local nginx_file="${nginx_dir}/careless-tunnel.conf"
  local backup=""
  ensure_tmp_dir
  mkdir -p "${nginx_dir}"
  if [[ -f "${nginx_file}" ]]; then
    backup="${TMP_DIR}/careless-tunnel.conf.bak"
    cp -p "${nginx_file}" "${backup}"
  fi

  local failure=""
  local entry host
  if ! apply_nginx_conf bootstrap "${nginx_file}"; then
    failure="Nginx rejected the bootstrap configuration"
  fi
  # UFW rules (80/443) were applied before this point so the HTTP-01 challenge
  # can reach the server.
  if [[ -z "${failure}" ]]; then
    for entry in "${HTTPS_PROXIES[@]}"; do
      host="${entry%:*}"
      if ! certbot certonly --nginx --non-interactive --agree-tos --register-unsafely-without-email \
        --cert-name "${host}" -d "${host}"; then
        failure="certbot failed for ${host}"
        break
      fi
      if ! nginx_has_cert "${host}"; then
        failure="certbot reported success but $(nginx_cert_dir "${host}") has no certificate"
        break
      fi
    done
  fi
  if [[ -z "${failure}" ]] && ! apply_nginx_conf final "${nginx_file}"; then
    failure="Nginx rejected the HTTPS configuration"
  fi
  if [[ -n "${failure}" ]]; then
    restore_file "${nginx_file}" "${backup}"
    if nginx -t; then
      reload_service nginx || warn "Reloading Nginx after restoring its configuration failed"
    fi
    die "${failure}; HTTPS is NOT configured and the previous Nginx configuration was restored"
  fi
  log "Configured Nginx + Let's Encrypt HTTPS proxy in ${nginx_file}"
}

configure_https_proxies() {
  if [[ ${#HTTPS_PROXIES[@]} -eq 0 ]]; then
    return 0
  fi
  local entry
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    for entry in "${HTTPS_PROXIES[@]}"; do
      log "[dry-run] Would configure ${PROXY_BACKEND:-caddy/nginx} HTTPS reverse proxy: https://${entry%:*} -> 127.0.0.1:${entry##*:}"
    done
    return 0
  fi
  case "${PROXY_BACKEND}" in
    caddy) configure_caddy ;;
    nginx) configure_nginx ;;
    *) die "No supported HTTPS proxy backend detected" ;;
  esac
}

# Removes only installer-owned proxy files and reloads the proxy.
remove_proxy_config() {
  local caddy_root="${INSTALL_ROOT}/etc/caddy"
  local caddyfile="${caddy_root}/Caddyfile"
  local snippet="${caddy_root}/conf.d/careless-tunnel.caddy"
  local nginx_file="${INSTALL_ROOT}/etc/nginx/conf.d/careless-tunnel.conf"

  if [[ -f "${snippet}" ]]; then
    rm -f "${snippet}" || record_error "Failed to remove ${snippet}"
    log "Removed Caddy proxy config ${snippet}"
    if [[ -f "${caddyfile}" ]] && grep -Fqx "${CADDY_IMPORT_MARKER}" "${caddyfile}"; then
      local others
      others="$(find "${caddy_root}/conf.d" -maxdepth 1 -name '*.caddy' 2>/dev/null | head -n 1)"
      if [[ -z "${others}" ]]; then
        ensure_tmp_dir
        local stripped="${TMP_DIR}/Caddyfile.stripped"
        awk -v marker="${CADDY_IMPORT_MARKER}" -v line="${CADDY_IMPORT_LINE}" '
          {
            if (skip) { skip = 0; if ($0 == line) next }
            if ($0 == marker) { skip = 1; next }
            print
          }
        ' "${caddyfile}" > "${stripped}"
        cat "${stripped}" > "${caddyfile}"
        log "Removed managed Caddy import from ${caddyfile}"
      else
        log "Keeping managed Caddy import because other conf.d/*.caddy files exist"
      fi
    fi
    if sys_cmd_available caddy; then
      caddy validate --config "${caddyfile}" --adapter caddyfile \
        || record_error "caddy validate failed after removing careless-tunnel config"
      reload_service caddy || record_error "Reloading Caddy failed"
    fi
  fi

  if [[ -f "${nginx_file}" ]]; then
    rm -f "${nginx_file}" || record_error "Failed to remove ${nginx_file}"
    log "Removed Nginx proxy config ${nginx_file} (certificates stay in /etc/letsencrypt; remove with certbot delete)"
    if sys_cmd_available nginx; then
      if nginx -t; then
        reload_service nginx || record_error "Reloading Nginx failed"
      else
        record_error "nginx -t failed after removing careless-tunnel config"
      fi
    fi
  fi
}

# Returns success when `careless-tunnel serve` of the installed binary knows
# <flag>. The help text is read completely first, so a reader that stops at
# the first match can never fail the writer under `pipefail`.
serve_supports() {
  local bin_path="$1"
  local flag="$2"
  local help_text
  help_text="$("${bin_path}" serve --help 2>/dev/null)" || return 1
  [[ "${help_text}" == *"${flag}"* ]]
}

# Certbot from a snap is started by `snap run`, which keeps the snap's data in
# root's home (/root/snap) and its temporary files below the real /tmp
# (/tmp/snap-private-tmp). The helper therefore runs without ProtectHome= and
# PrivateTmp= on such a server, and with /snap/bin on its PATH, where the
# launcher lives and which systemd does not search by default.
certbot_is_snap() {
  sys_cmd_available certbot || return 1
  local path target=""
  path="$(command -v certbot)"
  if [[ -L "${path}" ]]; then
    target="$(readlink "${path}" 2>/dev/null)" || target=""
  fi
  [[ "${path}" == /snap/* || "${target}" == /snap/* || "${target##*/}" == "snap" ]]
}

# Writes the units of the root helper and creates its state directory. Three
# units share one name:
# - .service runs `careless-tunnel auto-https-sync` once, as root (Certbot,
#   the Nginx site file and the Nginx reload all need root). It keeps its own
#   copy of the approved domains and does not take the server's word for them.
# - .path starts it whenever the server replaces the requests file. The server
#   writes a temporary file and renames it over the target; PathChanged= on
#   the file itself fires once per such rename (also for the first one, when
#   the file does not exist yet).
# - .timer starts it every five minutes: a change that arrives while a run is
#   still busy does not start another one, failed names are retried and names
#   nobody claims any more expire.
write_auto_https_units() {
  local unit_dir="${INSTALL_ROOT}/etc/systemd/system"
  local state_dir="${INSTALL_ROOT}${AUTO_HTTPS_STATE_DIR}"
  local sync_cmd="/usr/local/bin/careless-tunnel auto-https-sync --requests ${AUTO_HTTPS_REQUESTS_PATH} --status ${AUTO_HTTPS_STATUS_PATH}"
  local value
  for value in "${AUTO_HTTPS_DOMAINS[@]}"; do
    sync_cmd+=" --domain ${value}"
  done
  for value in "${PUBLIC_ADDRESSES[@]}"; do
    sync_cmd+=" --address ${value}"
  done
  sync_cmd+=" --upstream ${HTTP_BIND}"
  if [[ -n "${PROXY_BODY_LIMIT}" ]]; then
    sync_cmd+=" --body-limit ${PROXY_BODY_LIMIT}"
  fi

  local sandbox=$'ProtectHome=true\nPrivateTmp=true'
  if certbot_is_snap; then
    sandbox=$'# Certbot is a snap here: it is started from /snap/bin and needs the real\n# /root and /tmp, so this unit has no ProtectHome= or PrivateTmp=.\nEnvironment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin'
    log "Certbot is installed as a snap; ${AUTO_HTTPS_UNIT}.service runs without ProtectHome=/PrivateTmp="
  fi

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would create ${AUTO_HTTPS_STATE_DIR} (mode 0755, root:root) for the helper's status file"
    log "[dry-run] ${AUTO_HTTPS_UNIT}.service ExecStart=${sync_cmd}"
  else
    # Only root may write here: the server reads the status file and must
    # never be able to point a root write somewhere else.
    if [[ -L "${state_dir}" ]]; then
      die "${state_dir} is a symbolic link; refusing to keep the automatic HTTPS status there"
    fi
    mkdir -p "${state_dir}"
    maybe_chown "root:root" "${state_dir}"
    chmod 0755 "${state_dir}"
  fi

  # StartLimitIntervalSec=0: several hostnames claimed within seconds start the
  # helper several times; systemd's default start limit (5 starts in 10s)
  # would fail the service and, with it, the path unit, which then stops
  # watching for good.
  # After=time-sync.target: the helper gives a hostname up by the age of its
  # last claim, which a clock that is not set yet would get wrong.
  # TimeoutStartSec: a run starts no certificate request after 20 minutes and
  # gives one request 5 minutes, so it ends by itself well before this.
  write_unit_file "${unit_dir}/${AUTO_HTTPS_UNIT}.service" "[Unit]
Description=careless-tunnel automatic HTTPS: certificates and Nginx sites for claimed hostnames
Wants=network-online.target
After=network-online.target nginx.service time-sync.target
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=${sync_cmd}
TimeoutStartSec=30min
${sandbox}"

  write_unit_file "${unit_dir}/${AUTO_HTTPS_UNIT}.path" "[Unit]
Description=Run careless-tunnel automatic HTTPS when owners claim a hostname

[Path]
PathChanged=${AUTO_HTTPS_REQUESTS_PATH}
Unit=${AUTO_HTTPS_UNIT}.service

[Install]
WantedBy=paths.target"

  write_unit_file "${unit_dir}/${AUTO_HTTPS_UNIT}.timer" "[Unit]
Description=Retry and expire careless-tunnel automatic HTTPS hostnames

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
Unit=${AUTO_HTTPS_UNIT}.service

[Install]
WantedBy=timers.target"
}

# The helper and this installer both run Certbot and reload Nginx. On a re-run
# the path unit and the timer are stopped while the installer works, so the
# restarted server cannot start the helper in the middle of it;
# start_auto_https_units starts them again and runs the helper. Should the
# install stop before that, the exit trap starts them again.
pause_auto_https_triggers() {
  if [[ "${DRY_RUN}" -eq 1 ]] || ! sys_cmd_available systemctl; then
    return 0
  fi
  local unit_dir="${INSTALL_ROOT}/etc/systemd/system"
  local kind
  for kind in timer path; do
    if [[ -f "${unit_dir}/${AUTO_HTTPS_UNIT}.${kind}" ]]; then
      AUTO_HTTPS_TRIGGERS_PAUSED=1
      systemctl stop "${AUTO_HTTPS_UNIT}.${kind}" \
        || warn "Could not stop ${AUTO_HTTPS_UNIT}.${kind} while installing"
    fi
  done
  if [[ -f "${unit_dir}/${AUTO_HTTPS_UNIT}.service" ]]; then
    wait_for_auto_https_helper
  fi
}

# Whether the helper is in the middle of a run. A oneshot unit is "activating"
# while its program runs and "deactivating" while systemd cleans up after it.
auto_https_helper_is_running() {
  case "$(systemctl is-active "${AUTO_HTTPS_UNIT}.service" 2>/dev/null || true)" in
    activating|deactivating) return 0 ;;
    *) return 1 ;;
  esac
}

# Stopping its triggers does not stop a helper that is already running, and it
# may be in the middle of a certificate request. It gets a while to finish;
# after that it is stopped (what it asked Let's Encrypt for is on record by
# then, and its next run reloads Nginx and puts the site file in order).
wait_for_auto_https_helper() {
  local unit="${AUTO_HTTPS_UNIT}.service"
  local limit=120 step=2 waited=0
  while auto_https_helper_is_running; do
    if (( waited == 0 )); then
      log "Waiting for the running ${unit} to finish (at most ${limit} seconds)"
    fi
    if (( waited >= limit )); then
      warn "${unit} is still running; stopping it. It runs again at the end of this install"
      systemctl stop "${unit}" || warn "Could not stop ${unit} while installing"
      return 0
    fi
    sleep "${step}"
    waited=$(( waited + step ))
  done
}

# Enables and (re)starts the path unit and the timer, then runs the helper
# once so hostnames that are already claimed are set up right away. A failed
# first run is not a failed install: the timer retries it.
start_auto_https_units() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would enable and start ${AUTO_HTTPS_UNIT}.path and ${AUTO_HTTPS_UNIT}.timer, then run ${AUTO_HTTPS_UNIT}.service once"
    return 0
  fi
  if ! sys_cmd_available systemctl; then
    log "Skipping systemctl for ${AUTO_HTTPS_UNIT} under custom CARELESS_INSTALL_ROOT"
    return 0
  fi
  local unit
  for unit in "${AUTO_HTTPS_UNIT}.path" "${AUTO_HTTPS_UNIT}.timer"; do
    systemctl enable "${unit}" || die "systemctl enable ${unit} failed"
    systemctl restart "${unit}" || die "Starting ${unit} failed (check: journalctl -u ${unit} -n 50)"
  done
  AUTO_HTTPS_TRIGGERS_PAUSED=0
  log "Enabled ${AUTO_HTTPS_UNIT}.path and ${AUTO_HTTPS_UNIT}.timer; setting up the hostnames that are already claimed (certificates can take a minute)"
  if systemctl start "${AUTO_HTTPS_UNIT}.service"; then
    log "Automatic HTTPS ran once; it runs again whenever an owner adds a hostname"
  else
    warn "The first automatic HTTPS run failed (check: journalctl -u ${AUTO_HTTPS_UNIT} -n 50); it is retried every 5 minutes and whenever an owner adds a hostname"
  fi
}

# Stops and disables the path unit and the timer, stops a running helper and
# removes the three unit files. The caller reloads systemd afterwards.
remove_auto_https_units() {
  local unit_dir="${INSTALL_ROOT}/etc/systemd/system"
  local kind unit_path removed=0
  for kind in path timer service; do
    unit_path="${unit_dir}/${AUTO_HTTPS_UNIT}.${kind}"
    [[ -f "${unit_path}" ]] || continue
    if sys_cmd_available systemctl; then
      if [[ "${kind}" == "service" ]]; then
        systemctl stop "${AUTO_HTTPS_UNIT}.service" \
          || record_error "Failed to stop ${AUTO_HTTPS_UNIT}.service"
      else
        systemctl disable --now "${AUTO_HTTPS_UNIT}.${kind}" \
          || record_error "Failed to stop/disable ${AUTO_HTTPS_UNIT}.${kind}"
      fi
    fi
    rm -f "${unit_path}" || record_error "Failed to remove ${unit_path}"
    removed=1
  done
  if [[ "${removed}" -eq 1 ]]; then
    log "Stopped automatic HTTPS and removed the ${AUTO_HTTPS_UNIT} units"
  fi
}

# Removes the helper's Nginx sites and reloads Nginx, like remove_proxy_config
# does for the installer's own file.
remove_auto_https_sites() {
  local nginx_file="${INSTALL_ROOT}${AUTO_HTTPS_NGINX_CONF}"
  [[ -f "${nginx_file}" ]] || return 0
  rm -f "${nginx_file}" || record_error "Failed to remove ${nginx_file}"
  log "Removed the automatic HTTPS sites ${nginx_file} (certificates stay in /etc/letsencrypt; remove with certbot delete)"
  if sys_cmd_available nginx; then
    if nginx -t; then
      reload_service nginx || record_error "Reloading Nginx failed"
    else
      record_error "nginx -t failed after removing the automatic HTTPS sites"
    fi
  fi
}

# A server (re-)installed without --auto-https has the feature switched off:
# whatever an earlier run with the flag installed is removed. The state
# directories stay until `--uninstall --purge`.
remove_auto_https_install() {
  local unit_dir="${INSTALL_ROOT}/etc/systemd/system"
  local nginx_file="${INSTALL_ROOT}${AUTO_HTTPS_NGINX_CONF}"
  local kind found=0
  for kind in path timer service; do
    if [[ -f "${unit_dir}/${AUTO_HTTPS_UNIT}.${kind}" ]]; then
      found=1
    fi
  done
  if [[ "${found}" -eq 0 && ! -f "${nginx_file}" ]]; then
    return 0
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would switch automatic HTTPS off: stop and remove the ${AUTO_HTTPS_UNIT} units and ${AUTO_HTTPS_NGINX_CONF}, then reload Nginx"
    return 0
  fi
  log "No --auto-https given: switching automatic HTTPS off"
  remove_auto_https_units
  if [[ "${found}" -eq 1 ]] && sys_cmd_available systemctl; then
    systemctl daemon-reload || warn "systemctl daemon-reload failed"
  fi
  remove_auto_https_sites
}

# daemon-reload, enable, then an explicit restart so upgrades, flag changes and
# token rotations always reach the running process; finally verify readiness.
enable_and_verify_service() {
  local service_name="$1"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would run systemctl daemon-reload, enable ${service_name}, restart ${service_name} and verify it is active"
    return 0
  fi
  if ! sys_cmd_available systemctl; then
    log "Skipping systemctl for ${service_name} under custom CARELESS_INSTALL_ROOT"
    return 0
  fi
  systemctl daemon-reload || die "systemctl daemon-reload failed"
  systemctl enable "${service_name}" || die "systemctl enable ${service_name} failed"
  systemctl restart "${service_name}" \
    || die "Service ${service_name} failed to (re)start (check: journalctl -u ${service_name} -n 50)"
  if [[ -z "${INSTALL_ROOT}" ]]; then
    sleep 2
  fi
  if ! systemctl is-active --quiet "${service_name}"; then
    die "Service ${service_name} is not active after restart (check: journalctl -u ${service_name} -n 50)"
  fi
  log "Service ${service_name} restarted and active"
}

run_uninstall() {
  local service_name="careless-tunnel-${ROLE}"
  local unit_dir="${INSTALL_ROOT}/etc/systemd/system"
  local unit_path="${unit_dir}/${service_name}.service"
  local bin_path="${INSTALL_ROOT}/usr/local/bin/careless-tunnel"
  local config_dir="${INSTALL_ROOT}/etc/careless-tunnel"
  # Only the owner role keeps state here (its dashboard mappings).
  local state_dir="${INSTALL_ROOT}${OWNER_STATE_DIR}"
  # A server with --auto-https keeps the claimed hostnames and their status.
  local -a server_state_dirs=("${INSTALL_ROOT}${SERVER_STATE_DIR}" "${INSTALL_ROOT}${AUTO_HTTPS_STATE_DIR}")
  local server_state_dir

  local -a remaining=()
  local role
  for role in "${ALL_ROLES[@]}"; do
    if [[ "${role}" != "${ROLE}" && -f "${unit_dir}/careless-tunnel-${role}.service" ]]; then
      remaining+=("${role}")
    fi
  done

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would stop/disable ${service_name} and remove ${unit_path}"
    if [[ "${ROLE}" == "server" ]]; then
      log "[dry-run] Would remove installer-owned Caddy/Nginx proxy config and reload the proxy"
      log "[dry-run] Would stop and remove the ${AUTO_HTTPS_UNIT} units and ${AUTO_HTTPS_NGINX_CONF} (automatic HTTPS), if installed"
      if [[ "${PURGE}" -eq 1 ]]; then
        log "[dry-run] Would purge ${SERVER_STATE_DIR} and ${AUTO_HTTPS_STATE_DIR} (automatic HTTPS state)"
      fi
    fi
    if [[ "${ROLE}" == "owner" && "${PURGE}" -eq 1 ]]; then
      log "[dry-run] Would purge ${state_dir} (the owner's dashboard mappings)"
    fi
    if [[ ${#remaining[@]} -gt 0 ]]; then
      log "[dry-run] Would preserve ${bin_path}, ${config_dir} and user '${SERVICE_USER}' (still used by: ${remaining[*]})"
    else
      log "[dry-run] Would remove ${bin_path}"
      if [[ "${PURGE}" -eq 1 ]]; then
        log "[dry-run] Would purge ${config_dir} and user '${SERVICE_USER}'"
      fi
    fi
    return 0
  fi

  if sys_cmd_available systemctl; then
    if [[ -f "${unit_path}" ]]; then
      systemctl disable --now "${service_name}" \
        || die "Failed to stop/disable ${service_name}; its unit was left in place"
      log "Stopped and disabled ${service_name}"
    else
      log "${service_name} unit is not installed; nothing to stop"
    fi
  elif [[ -n "${INSTALL_ROOT}" ]]; then
    log "Skipping systemctl under custom CARELESS_INSTALL_ROOT"
  else
    die "systemctl is required to stop ${service_name}"
  fi

  if [[ -f "${unit_path}" ]]; then
    rm -f "${unit_path}" || die "Failed to remove ${unit_path}"
    log "Removed ${unit_path}"
  fi
  if [[ "${ROLE}" == "server" ]]; then
    remove_auto_https_units
  fi
  if sys_cmd_available systemctl; then
    systemctl daemon-reload || record_error "systemctl daemon-reload failed"
  fi

  if [[ "${ROLE}" == "server" ]]; then
    remove_proxy_config
    remove_auto_https_sites
    for server_state_dir in "${server_state_dirs[@]}"; do
      [[ -d "${server_state_dir}" || -L "${server_state_dir}" ]] || continue
      if [[ "${PURGE}" -eq 1 ]]; then
        rm -rf "${server_state_dir}" || record_error "Failed to remove ${server_state_dir}"
        log "Purged ${server_state_dir}"
      else
        log "Preserved ${server_state_dir} (automatic HTTPS state; pass --purge to remove it)"
      fi
    done
  fi

  if [[ "${ROLE}" == "owner" && -d "${state_dir}" ]]; then
    if [[ "${PURGE}" -eq 1 ]]; then
      rm -rf "${state_dir}" || record_error "Failed to remove ${state_dir}"
      log "Purged ${state_dir}"
    else
      log "Preserved ${state_dir} (the dashboard mappings; pass --purge to remove them)"
    fi
  fi

  if [[ ${#remaining[@]} -gt 0 ]]; then
    log "Preserved ${bin_path}, ${config_dir} and user '${SERVICE_USER}' because other careless-tunnel role(s) remain installed: ${remaining[*]}"
  else
    if [[ -f "${bin_path}" ]]; then
      rm -f "${bin_path}" || record_error "Failed to remove ${bin_path}"
      log "Removed ${bin_path}"
    fi
    if [[ "${PURGE}" -eq 1 ]]; then
      if [[ -d "${config_dir}" ]]; then
        rm -rf "${config_dir}" || record_error "Failed to remove ${config_dir}"
        log "Purged ${config_dir}"
      fi
      if service_user_exists; then
        if sys_cmd_available userdel; then
          if userdel "${SERVICE_USER}"; then
            log "Removed system user '${SERVICE_USER}'"
          else
            record_error "userdel ${SERVICE_USER} failed"
          fi
        elif [[ -n "${INSTALL_ROOT}" ]]; then
          log "Skipping user removal under custom CARELESS_INSTALL_ROOT"
        else
          record_error "userdel not found; system user '${SERVICE_USER}' was not removed"
        fi
      fi
    else
      log "Preserved ${config_dir} (pass --purge to remove the token and config)"
    fi
  fi

  if (( UNINSTALL_ERRORS > 0 )); then
    die "Uninstall of ${service_name} finished with ${UNINSTALL_ERRORS} error(s); see warnings above"
  fi
  log "Uninstalled ${service_name}"
}

port_of_listener_is_low() {
  local addr="$1"
  local port
  port="$(extract_port_from_addr "${addr}")"
  (( 10#${port} < 1024 ))
}

# Caddy/Nginx listen on *:80 and *:443, which collides with a tunnel listener
# on either port whatever address it binds (loopback included).
proxy_conflicts_with() {
  local addr="$1"
  local port
  [[ -n "${addr}" ]] || return 1
  port="$(extract_port_from_addr "${addr}")"
  (( 10#${port} == 80 || 10#${port} == 443 ))
}

install_server() {
  validate_socket_addr "--bind" "${BIND}"

  # Native listeners default to :80/:443 only without an HTTPS reverse proxy
  # or automatic HTTPS, which need those ports themselves. With --auto-https
  # the HTTP Host listener sits on loopback behind the Nginx sites instead.
  if auto_https_enabled; then
    [[ -n "${HTTP_BIND}" ]] || HTTP_BIND="${DEFAULT_AUTO_HTTPS_HTTP_BIND}"
  elif [[ "${ENABLE_DOMAINS}" -eq 1 && ${#HTTPS_PROXIES[@]} -eq 0 ]]; then
    [[ -n "${HTTP_BIND}" ]] || HTTP_BIND="${DEFAULT_HTTP_BIND}"
    [[ -n "${TLS_BIND}" ]] || TLS_BIND="${DEFAULT_TLS_BIND}"
  fi
  if [[ -n "${HTTP_BIND}" ]]; then
    validate_socket_addr "--http-bind" "${HTTP_BIND}"
  fi
  if [[ -n "${TLS_BIND}" ]]; then
    validate_socket_addr "--tls-bind" "${TLS_BIND}"
  fi
  if [[ -n "${HTTP_BIND}" && -n "${TLS_BIND}" && "${HTTP_BIND}" == "${TLS_BIND}" ]]; then
    die "--http-bind and --tls-bind must use distinct socket addresses"
  fi
  resolve_auto_https_settings
  resolve_invite_settings
  if [[ ${#HTTPS_PROXIES[@]} -gt 0 ]] || auto_https_enabled; then
    local listener
    local port_user="--https-proxy needs ports 80/443 for Caddy/Nginx"
    if [[ ${#HTTPS_PROXIES[@]} -eq 0 ]]; then
      port_user="--auto-https needs ports 80/443 for Nginx"
    fi
    for listener in "${HTTP_BIND}" "${TLS_BIND}" "${STATUS_BIND}" "${INVITE_BIND}"; do
      if proxy_conflicts_with "${listener}"; then
        die "${port_user}; move --http-bind/--tls-bind/--status-bind/--invite-bind to other ports"
      fi
    done
  fi
  local bin_path="${INSTALL_ROOT}/usr/local/bin/careless-tunnel"
  local config_dir="${INSTALL_ROOT}/etc/careless-tunnel"
  local env_file="${config_dir}/tunnel.env"
  local unit_path="${INSTALL_ROOT}/etc/systemd/system/careless-tunnel-server.service"

  # Decide and validate the token source before anything is downloaded or written.
  local token_source="generate"
  TOKEN_VALUE=""
  if [[ -n "${TOKEN_FILE}" ]]; then
    read_token_file "${TOKEN_FILE}"
    token_source="file"
  elif [[ -f "${env_file}" && "${ROTATE_TOKEN}" -eq 0 ]]; then
    token_source="preserve"
  elif [[ -n "${CARELESS_TUNNEL_TOKEN:-}" && "${ROTATE_TOKEN}" -eq 0 ]]; then
    validate_token "CARELESS_TUNNEL_TOKEN" "${CARELESS_TUNNEL_TOKEN}"
    TOKEN_VALUE="${CARELESS_TUNNEL_TOKEN}"
    token_source="env"
  fi

  local quic_port
  quic_port="$(extract_port_from_addr "${BIND}")"
  local need_low_ports="${ALLOW_LOW_PORTS}"
  if port_of_listener_is_low "${BIND}"; then
    need_low_ports=1
  fi
  local low_listener
  for low_listener in "${HTTP_BIND}" "${TLS_BIND}" "${STATUS_BIND}" "${INVITE_BIND}"; do
    if [[ -n "${low_listener}" ]] && port_of_listener_is_low "${low_listener}"; then
      need_low_ports=1
    fi
  done

  local target
  target="$(detect_target)"
  require_systemd
  detect_proxy_backend
  if [[ -n "${PROXY_BODY_LIMIT}" ]]; then
    if [[ "${PROXY_BACKEND}" == "caddy" ]]; then
      log "--proxy-body-limit has no effect with Caddy, which does not limit request bodies"
    elif [[ ${#HTTPS_PROXIES[@]} -eq 0 ]] && ! auto_https_enabled; then
      warn "--proxy-body-limit has no effect without --https-proxy or --auto-https"
    fi
  fi
  if auto_https_enabled && [[ ${#PUBLIC_ADDRESSES[@]} -eq 0 ]]; then
    detect_public_addresses
  fi

  fetch_and_install_binary "${target}" "${bin_path}"
  # A binary without automatic HTTPS would not start with its flags, so the
  # installed one is asked before the unit is touched (a dry run installs none).
  if auto_https_enabled; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      log "[dry-run] Would check that the installed release supports automatic HTTPS (careless-tunnel ${AUTO_HTTPS_MIN_VERSION} or newer)"
    elif ! serve_supports "${bin_path}" "--auto-https-domain"; then
      die "--auto-https needs careless-tunnel ${AUTO_HTTPS_MIN_VERSION} or newer, but ${RESOLVED_TAG} was installed; re-run with a newer --version or without --auto-https. The service unit was not changed and the server was not restarted"
    fi
  fi
  ensure_service_user

  local token_status
  if [[ "${token_source}" == "file" ]]; then
    write_token_env_file "${config_dir}" "${env_file}" "${TOKEN_VALUE}"
    token_status="installed from --token-file"
  elif [[ "${token_source}" == "preserve" ]]; then
    if [[ -n "${CARELESS_TUNNEL_TOKEN:-}" ]]; then
      warn "Ignoring CARELESS_TUNNEL_TOKEN because ${env_file} already exists (use --rotate-token or --token-file to replace it)"
    fi
    log "Preserving existing token in ${env_file} (use --rotate-token to replace)"
    tighten_token_env_file "${env_file}"
    token_status="existing token preserved"
  elif [[ "${token_source}" == "env" ]]; then
    write_token_env_file "${config_dir}" "${env_file}" "${TOKEN_VALUE}"
    token_status="installed from CARELESS_TUNNEL_TOKEN"
  elif [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] Would generate a new 256-bit token into ${env_file}"
    token_status="new token would be generated"
  else
    local generated
    generated="$("${bin_path}" generate-token)" || die "careless-tunnel generate-token failed"
    validate_token "Generated token" "${generated}"
    write_token_env_file "${config_dir}" "${env_file}" "${generated}"
    generated=""
    if [[ "${ROTATE_TOKEN}" -eq 1 ]]; then
      token_status="token rotated (owners and monitors must be updated)"
    else
      token_status="new 256-bit token generated"
    fi
    log "Generated new 256-bit tunnel token in ${env_file}"
  fi
  TOKEN_VALUE=""

  if auto_https_enabled; then
    pause_auto_https_triggers
  else
    remove_auto_https_install
  fi

  local exec_cmd="/usr/local/bin/careless-tunnel serve --bind ${BIND}"
  if [[ -n "${HTTP_BIND}" ]]; then
    exec_cmd+=" --http-bind ${HTTP_BIND}"
  fi
  if [[ -n "${TLS_BIND}" ]]; then
    exec_cmd+=" --tls-bind ${TLS_BIND}"
  fi
  if [[ -n "${STATUS_BIND}" ]]; then
    exec_cmd+=" --status-bind ${STATUS_BIND}"
  fi
  if [[ -n "${INVITE_BIND}" ]]; then
    exec_cmd+=" --invite-bind ${INVITE_BIND}"
  fi
  if [[ -n "${INVITE_PUBLIC_URL}" ]]; then
    exec_cmd+=" --invite-public-url ${INVITE_PUBLIC_URL}"
  fi
  # Releases after v0.3.0 tell owner dashboards which hostnames and proxied
  # ports this server offers. An older binary would not start with these
  # flags, so ask the installed one (a dry run installs none and omits them).
  if [[ "${DRY_RUN}" -eq 0 ]] && "${bin_path}" serve --help 2>/dev/null | grep -q -- '--https-proxy'; then
    local advertised
    if [[ -n "${HTTP_BIND}" || -n "${TLS_BIND}" ]]; then
      for advertised in ${DOMAINS[@]+"${DOMAINS[@]}"}; do
        exec_cmd+=" --domain ${advertised}"
      done
    fi
    # Several hostnames may front one port (the proxy serves them all), but
    # serve accepts a port under one name only: the first one listed wins.
    local advertised_ports=" " advertised_port
    for advertised in ${HTTPS_PROXIES[@]+"${HTTPS_PROXIES[@]}"}; do
      advertised_port="$((10#${advertised##*:}))"
      case "${advertised_ports}" in
        *" ${advertised_port} "*) continue ;;
      esac
      advertised_ports+="${advertised_port} "
      exec_cmd+=" --https-proxy ${advertised}"
    done
  fi
  # Automatic HTTPS: the server writes the claimed hostnames to the requests
  # file and reads their state from the status file. ProtectSystem=strict
  # leaves the unit exactly one writable path, its StateDirectory=.
  local state_block=""
  if auto_https_enabled; then
    local approved
    for approved in "${AUTO_HTTPS_DOMAINS[@]}"; do
      exec_cmd+=" --auto-https-domain ${approved}"
    done
    exec_cmd+=" --auto-https-requests ${AUTO_HTTPS_REQUESTS_PATH} --auto-https-status ${AUTO_HTTPS_STATUS_PATH}"
    # Dashboards show these as where a hostname's DNS record has to point: the
    # same addresses the helper checks the record against.
    local public_address
    for public_address in "${PUBLIC_ADDRESSES[@]}"; do
      exec_cmd+=" --auto-https-address ${public_address}"
    done
    state_block="StateDirectory=${SERVER_STATE_DIR##*/}"$'\nStateDirectoryMode=0700\n'
  fi

  local caps_block=""
  if [[ "${need_low_ports}" -eq 1 ]]; then
    caps_block=$'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n'
  fi

  # The helper's units and state directory come first: a server unit with the
  # automatic HTTPS flags is only written once they are in place.
  if auto_https_enabled; then
    write_auto_https_units
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] ExecStart=${exec_cmd}"
  fi
  write_unit_file "${unit_path}" "[Unit]
Description=careless-tunnel public relay
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
EnvironmentFile=${TOKEN_ENV_PATH}
ExecStart=${exec_cmd}
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
${state_block}${caps_block}
[Install]
WantedBy=multi-user.target"

  enable_and_verify_service "careless-tunnel-server"
  # Firewall rules go in before the proxy so Certbot's HTTP-01 challenge works.
  configure_ufw_rules
  configure_https_proxies
  if auto_https_enabled; then
    start_auto_https_units
    # A re-run without --https-proxy leaves the sites of an earlier run in
    # place; the helper never touches a hostname another Nginx file serves.
    local old_sites="${INSTALL_ROOT}/etc/nginx/conf.d/careless-tunnel.conf"
    if [[ ${#HTTPS_PROXIES[@]} -eq 0 && -f "${old_sites}" ]]; then
      warn "${old_sites} from an earlier --https-proxy run is still in place. A hostname it serves cannot be added from a dashboard (it shows as a conflict) until that file is removed and Nginx is reloaded: sudo rm ${old_sites} && sudo nginx -t && sudo systemctl reload nginx"
    fi
  fi

  print_server_summary "${quic_port}" "${token_status}"
}

print_server_summary() {
  local quic_port="$1"
  local token_status="$2"

  local example_host="dnd.example.com"
  if [[ ${#DOMAINS[@]} -gt 0 ]]; then
    example_host="${DOMAINS[0]}"
  elif auto_https_enabled; then
    example_host="app.${AUTO_HTTPS_DOMAINS[0]}"
  fi
  local primary_host="<YOUR_SERVER_DOMAIN_OR_IP>"
  if [[ ${#DOMAINS[@]} -gt 0 ]]; then
    primary_host="${DOMAINS[0]}"
  elif [[ ${#HTTPS_PROXIES[@]} -gt 0 ]]; then
    primary_host="${HTTPS_PROXIES[0]%:*}"
  fi

  local -a specs=()
  local routing="raw tcp:/udp: ports only"
  if [[ -n "${HTTP_BIND}" && -n "${TLS_BIND}" ]]; then
    specs+=("domain:${example_host}:30000")
    routing="HTTP Host on ${HTTP_BIND} and TLS SNI on ${TLS_BIND}"
  elif [[ -n "${HTTP_BIND}" ]]; then
    specs+=("http:${example_host}:30000")
    routing="HTTP Host on ${HTTP_BIND} only (use http: specs)"
  elif [[ -n "${TLS_BIND}" ]]; then
    specs+=("tls:${example_host}:30000")
    routing="TLS SNI on ${TLS_BIND} only (use tls: specs)"
  fi
  local entry seen_ports=" "
  if [[ ${#HTTPS_PROXIES[@]} -gt 0 ]]; then
    routing="${routing}; HTTPS proxy (${PROXY_BACKEND:-caddy/nginx}):"
    for entry in "${HTTPS_PROXIES[@]}"; do
      routing="${routing} https://${entry%:*} -> 127.0.0.1:${entry##*:}"
      if [[ "${seen_ports}" != *" ${entry##*:} "* ]]; then
        specs+=("tcp:${entry##*:}")
        seen_ports+="${entry##*:} "
      fi
    done
  else
    specs+=("tcp:25565")
  fi
  # Automatic HTTPS: which domains are approved, and what a hostname's DNS
  # record has to point at. An A record is all a hostname needs, so a server
  # with both address families is described by its IPv4 address.
  local approved_domains="" record_hint="" address
  if auto_https_enabled; then
    local approved ipv4_list="" ipv6_list=""
    for approved in "${AUTO_HTTPS_DOMAINS[@]}"; do
      approved_domains+="${approved_domains:+, }${approved}"
    done
    for address in "${PUBLIC_ADDRESSES[@]}"; do
      if [[ "${address}" == *:* ]]; then
        ipv6_list+="${ipv6_list:+ or }${address}"
      else
        ipv4_list+="${ipv4_list:+ or }${address}"
      fi
    done
    if [[ -n "${ipv4_list}" ]]; then
      record_hint="an A record at ${ipv4_list}"
    else
      record_hint="an AAAA record at ${ipv6_list}"
    fi
    routing="${routing}; automatic HTTPS (nginx) for hostnames under ${approved_domains}"
  fi
  local example_expose="${specs[*]}"

  local installer_url="https://github.com/${REPO}/releases/latest/download/install.sh"
  local -a cmd_args=(
    "--role owner"
    "--token-file ${TOKEN_FILE_HINT}"
    "--server ${primary_host}:${quic_port}"
    "--expose \"${example_expose}\""
  )
  if [[ "${REPO}" != "${DEFAULT_REPO}" ]]; then
    cmd_args+=("--repo ${REPO}")
  fi
  if [[ -n "${RESOLVED_TAG}" ]]; then
    installer_url="https://github.com/${REPO}/releases/download/${RESOLVED_TAG}/install.sh"
    cmd_args+=("--version ${RESOLVED_TAG}")
  fi

  local heading="careless-tunnel server is installed and running!"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    heading="careless-tunnel server dry run complete (nothing was changed)"
  fi

  printf '\n========================================================================\n'
  printf '%s\n' "${heading}"
  printf '========================================================================\n\n'
  printf 'Token: %s. It is stored in %s (0600 root:root) and is never printed.\n' \
    "${token_status}" "${TOKEN_ENV_PATH}"
  printf 'Copy it to the owner over a secure channel; print it on this server with:\n'
  printf "  sudo grep '^CARELESS_TUNNEL_TOKEN=' %s | cut -d= -f2-\n\n" "${TOKEN_ENV_PATH}"
  printf 'Save it on the owner as a root-only file (chmod 0600), then run there\n'
  printf '(adjust the example local ports to your services):\n\n'
  printf '  curl -fsSL %s | sudo bash -s -- \\\n' "${installer_url}"
  local i last=$((${#cmd_args[@]} - 1))
  for ((i = 0; i < ${#cmd_args[@]}; i++)); do
    if (( i < last )); then
      printf '    %s \\\n' "${cmd_args[i]}"
    else
      printf '    %s\n' "${cmd_args[i]}"
    fi
  done
  if [[ -n "${INVITE_BIND}" ]]; then
    local invite_cmd="sudo careless-tunnel invite --expose \"${example_expose}\""
    if [[ "${STATUS_BIND}" != "${DEFAULT_STATUS_BIND}" ]]; then
      invite_cmd+=" --admin-url http://${STATUS_BIND}"
    fi
    if [[ -z "${INVITE_PUBLIC_URL}" ]]; then
      invite_cmd+=" --public-url https://<YOUR_PUBLIC_HOST>"
    fi
    # The device installs the same release from the same repository as this
    # server, so the invite pins both.
    if [[ "${REPO}" != "${DEFAULT_REPO}" ]]; then
      invite_cmd+=" --repo ${REPO}"
    fi
    if [[ -n "${RESOLVED_TAG}" ]]; then
      invite_cmd+=" --version ${RESOLVED_TAG}"
    fi
    printf '\nOr add a client device (Linux, macOS or Windows) in one command. Run on this server:\n\n'
    printf '  %s\n\n' "${invite_cmd}"
    printf 'and send the printed one-time command (curl ... | sudo bash -s -- ... for Linux\n'
    printf 'and macOS, or the PowerShell command for Windows) to whoever sets up the device.\n'
    printf 'Each invite works once and expires after 15m (--ttl).\n'
    if [[ -n "${INVITE_HOST}" ]]; then
      local proxied=0 entry
      if [[ ${#HTTPS_PROXIES[@]} -gt 0 ]]; then
        for entry in "${HTTPS_PROXIES[@]}"; do
          if proxy_routes_invites "${entry%:*}"; then
            proxied=1
          fi
        done
      fi
      if [[ "${proxied}" -eq 0 ]]; then
        printf 'Route %s%s* (bootstrap scripts and POST %sredeem) to http://%s in your\n' \
          "${INVITE_PUBLIC_URL%/}" "${INVITE_PATH}" "${INVITE_PATH}" "$(invite_upstream)"
        printf 'HTTPS reverse proxy (no caching, no buffering, no access log).\n'
      fi
    fi
  fi
  if auto_https_enabled; then
    local is_on="is on" can_add="can now add" under="that domain"
    if [[ "${DRY_RUN}" -eq 1 ]]; then
      is_on="would be on"
      can_add="could then add"
    fi
    if [[ ${#AUTO_HTTPS_DOMAINS[@]} -gt 1 ]]; then
      under="one of those domains"
    fi
    printf '\nAutomatic HTTPS %s for: %s\n' "${is_on}" "${approved_domains}"
    printf 'Owners %s any hostname under %s (for example app.%s) in their\n' "${can_add}" "${under}" "${AUTO_HTTPS_DOMAINS[0]}"
    printf 'dashboard, after pointing %s for that hostname.\n' "${record_hint}"
    printf 'This server then gets the certificate and sets up the HTTPS site by itself.\n'
  fi
  printf '\nNotes:\n'
  printf '  - Routing:      %s\n' "${routing}"
  printf '  - Server --domain values feed setup, these examples and (after v0.3.0) the names\n'
  printf '    offered in the owner dashboard; they are NOT a hostname allowlist. Any token\n'
  printf '    holder may claim any hostname or port.\n'
  printf '  - Also open every raw tcp:/udp: port owners will claim (e.g. sudo ufw allow 25565/tcp).\n'
  if [[ -n "${RELEASE_BASE_URL}" ]]; then
    printf '  - Release mirror: set the same CARELESS_RELEASE_BASE_URL for the owner install too.\n'
  fi
  printf '  - Check status: sudo systemctl status careless-tunnel-server\n'
  printf '  - Follow logs:  sudo journalctl -u careless-tunnel-server -f\n'
  if auto_https_enabled; then
    printf '  - HTTPS setup:  sudo journalctl -u %s -n 50 (certificates and sites)\n' "${AUTO_HTTPS_UNIT}"
  fi
}

install_owner() {
  [[ -n "${SERVER_ADDR}" ]] || die "--role owner requires --server <host[:port]>"
  [[ -n "${EXPOSE_SPECS}" ]] || die "--role owner requires --expose \"<specs>\""

  validate_server_arg "${SERVER_ADDR}"
  validate_expose_specs "${EXPOSE_SPECS}"
  if [[ -n "${TARGET_IP}" ]]; then
    validate_ip_arg "${TARGET_IP}"
  fi

  local target
  target="$(detect_target)"
  require_systemd
  local bin_path="${INSTALL_ROOT}/usr/local/bin/careless-tunnel"
  local config_dir="${INSTALL_ROOT}/etc/careless-tunnel"
  local env_file="${config_dir}/tunnel.env"
  local state_dir="${INSTALL_ROOT}${OWNER_STATE_DIR}"
  local mappings_file="${INSTALL_ROOT}${OWNER_MAPPINGS_PATH}"
  local unit_path="${INSTALL_ROOT}/etc/systemd/system/careless-tunnel-owner.service"

  # Validate the token before anything is downloaded or written.
  TOKEN_VALUE=""
  if [[ -n "${TOKEN_FILE}" ]]; then
    read_token_file "${TOKEN_FILE}"
  elif [[ -n "${CARELESS_TUNNEL_TOKEN:-}" ]]; then
    validate_token "CARELESS_TUNNEL_TOKEN" "${CARELESS_TUNNEL_TOKEN}"
    TOKEN_VALUE="${CARELESS_TUNNEL_TOKEN}"
  elif [[ -f "${env_file}" ]]; then
    log "Preserving existing token in ${env_file}"
  elif [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] A real run requires --token-file <path> or CARELESS_TUNNEL_TOKEN"
  elif [[ -t 0 ]]; then
    local entered=""
    read -rsp "Enter tunnel token: " entered
    printf '\n' >&2
    validate_token "Entered token" "${entered}"
    TOKEN_VALUE="${entered}"
  else
    die "--role owner requires --token-file <path> (or CARELESS_TUNNEL_TOKEN)"
  fi
  guard_shared_token "${env_file}"

  fetch_and_install_binary "${target}" "${bin_path}"
  ensure_service_user

  if [[ -n "${TOKEN_VALUE}" ]]; then
    write_token_env_file "${config_dir}" "${env_file}" "${TOKEN_VALUE}"
    TOKEN_VALUE=""
  else
    tighten_token_env_file "${env_file}"
  fi

  seed_owner_mappings "${state_dir}" "${mappings_file}"

  # The mappings live in the --config file, not on the command line, so edits
  # made in the dashboard (including removals) survive restarts and reboots.
  local exec_cmd="/usr/local/bin/careless-tunnel"
  if [[ -n "${TARGET_IP}" ]]; then
    exec_cmd+=" ip:${TARGET_IP}"
  fi
  exec_cmd+=" --server ${SERVER_ADDR} --config ${OWNER_MAPPINGS_PATH}"

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "[dry-run] ExecStart=${exec_cmd}"
  fi
  write_unit_file "${unit_path}" "[Unit]
Description=careless-tunnel owner
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
EnvironmentFile=${TOKEN_ENV_PATH}
ExecStart=${exec_cmd}
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
StateDirectory=careless-tunnel
StateDirectoryMode=0700

[Install]
WantedBy=multi-user.target"

  # A stale report from a previous run must not be mistaken for this start.
  local dashboard_file="${state_dir}/${OWNER_DASHBOARD_FILE}"
  if [[ "${DRY_RUN}" -eq 0 && ! -L "${state_dir}" ]]; then
    rm -f "${dashboard_file}"
  fi
  enable_and_verify_service "careless-tunnel-owner"
  if [[ "${DRY_RUN}" -eq 0 ]]; then
    wait_for_dashboard "${dashboard_file}"
  fi
  local ui_url="${DASHBOARD_URL}"
  if [[ "${DASHBOARD_STATUS}" == "url" ]]; then
    ui_url="${REPORTED_DASHBOARD_URL}"
  fi
  local ui_hostport="${ui_url#http://}"
  local ui_port="${ui_hostport##*:}"

  local heading="careless-tunnel owner: installation details"
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    heading="careless-tunnel owner dry run complete (nothing was changed)"
  fi
  printf '\n------------------------------------------------------------------------\n'
  printf '%s\n' "${heading}"
  printf '%s\n' '------------------------------------------------------------------------'
  printf '  - Server:       %s\n' "${SERVER_ADDR}"
  if [[ "${MAPPINGS_KEPT}" -eq 1 ]]; then
    printf '  - Mappings:     kept your saved mappings in %s\n' "${OWNER_MAPPINGS_PATH}"
    printf '                  (not re-applied from --expose: %s; add any missing one in the dashboard)\n' "${EXPOSE_SPECS}"
  else
    printf '  - Mappings:     %s\n' "${EXPOSE_SPECS}"
    printf '                  (saved in %s; changes made in the dashboard are kept there)\n' "${OWNER_MAPPINGS_PATH}"
  fi
  printf '  - Token:        stored in %s (never printed)\n' "${TOKEN_ENV_PATH}"
  if [[ -n "${TOKEN_FILE}" ]]; then
    printf '  - You may now securely delete %s\n' "${TOKEN_FILE}"
  fi
  printf '  - Check status: sudo systemctl status careless-tunnel-owner\n'
  printf '  - Follow logs:  sudo journalctl -u careless-tunnel-owner -f\n'
  if [[ "${DASHBOARD_STATUS}" != "headless" ]]; then
    printf '  - Headless:     from your own computer, run ssh -L %s:%s <user>@<this-machine>\n' \
      "${ui_port}" "${ui_hostport}"
    printf '                  and open the URL below there\n'
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '  - Dashboard:    %s (after a real install)\n' "${DASHBOARD_URL}"
  elif [[ "${DASHBOARD_STATUS}" == "headless" ]]; then
    print_headless_banner
  else
    if [[ "${DASHBOARD_STATUS}" == "none" ]]; then
      printf '\nNote: the dashboard has not confirmed it is up yet; if the page does not load, check: sudo journalctl -u careless-tunnel-owner -n 50\n'
    fi
    print_dashboard_banner "${ui_url}"
  fi
}

main() {
  parse_args "$@"

  case "${ROLE}" in
    server|owner) ;;
    monitor)
      if [[ "${UNINSTALL}" -ne 1 ]]; then
        die "install.sh does not install the monitor role; use --role monitor only with --uninstall/--purge (see docs/reference.md for the monitor unit)"
      fi
      ;;
    *) die "Unsupported --role '${ROLE}' (expected: server, owner, or monitor for --uninstall/--purge)" ;;
  esac
  validate_version "${VERSION}"
  validate_repo "${REPO}"
  validate_release_base_url
  require_root_if_needed

  if [[ "${UNINSTALL}" -eq 1 ]]; then
    run_uninstall
    return 0
  fi

  require_linux
  case "${ROLE}" in
    server) install_server ;;
    owner) install_owner ;;
  esac
}

if [[ "${CARELESS_INSTALLER_SOURCE_ONLY:-0}" != "1" ]]; then
  main "$@"
fi
