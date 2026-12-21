#!/usr/bin/env bash
set -euo pipefail

# Hermetic tests for install.sh. Every system tool the installer may touch
# (systemctl, useradd, userdel, ufw, caddy, nginx, certbot, id, chown) is
# mocked, and all writes happen below CARELESS_INSTALL_ROOT inside a temporary
# directory. Runs with macOS /bin/bash 3.2 and Linux bash 5, bsdtar and GNU tar.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="${REPO_ROOT}/install.sh"

PASS_COUNT=0

WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

# Keep macOS tar from adding AppleDouble `._*` members to fixture archives.
export COPYFILE_DISABLE=1

compute_sha256() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  else
    shasum -a 256 "${file}" | awk '{print $1}'
  fi
}

file_mode() {
  local path="$1"
  if stat -c '%a' "${path}" >/dev/null 2>&1; then
    stat -c '%a' "${path}"
  else
    stat -f '%Lp' "${path}"
  fi
}

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '  PASS: %s\n' "$1"
}

fail() {
  printf '  FAIL: %s\n' "$1" >&2
  exit 1
}

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "${haystack}" == *"${needle}"* ]]; then
    pass "${label}"
  else
    printf 'Expected to find: %s\nIn:\n%s\n' "${needle}" "${haystack}" >&2
    fail "${label}"
  fi
}

assert_not_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "${haystack}" != *"${needle}"* ]]; then
    pass "${label}"
  else
    printf 'Expected NOT to find: %s\nIn:\n%s\n' "${needle}" "${haystack}" >&2
    fail "${label}"
  fi
}

assert_eq() {
  local actual="$1"
  local expected="$2"
  local label="$3"
  if [[ "${actual}" == "${expected}" ]]; then
    pass "${label}"
  else
    printf 'Expected: %s\nActual:   %s\n' "${expected}" "${actual}" >&2
    fail "${label}"
  fi
}

assert_exists() {
  if [[ -e "$1" ]]; then pass "$2"; else fail "$2 (missing: $1)"; fi
}

assert_absent() {
  if [[ ! -e "$1" ]]; then pass "$2"; else fail "$2 (still present: $1)"; fi
}

line_of() {
  # Prints the first line number of a fixed-string match in a file (0 if none).
  local needle="$1"
  local file="$2"
  local found
  found="$(grep -nF -- "${needle}" "${file}" | head -n 1 | cut -d: -f1)"
  printf '%s' "${found:-0}"
}

# ---------------------------------------------------------------------------
# Mock tools
MOCK_SRC="${WORK_DIR}/mock-src"
MOCK_LOG="${WORK_DIR}/mock-calls.log"
mkdir -p "${MOCK_SRC}"

for tool in useradd userdel ufw chown; do
  cat > "${MOCK_SRC}/${tool}" <<EOF
#!/usr/bin/env bash
printf '${tool} %s\n' "\$*" >> "\${CARELESS_TEST_LOG}"
exit 0
EOF
done

# Restarting the owner reports the dashboard like the real owner does, when a
# test asks for it with CARELESS_TEST_DASHBOARD_URL (a URL or `headless`).
cat > "${MOCK_SRC}/systemctl" <<'EOF'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "${CARELESS_TEST_LOG}"
if [[ "$*" == "restart careless-tunnel-owner" && -n "${CARELESS_TEST_DASHBOARD_URL:-}" ]]; then
  mkdir -p "${CARELESS_INSTALL_ROOT}/var/lib/careless-tunnel"
  printf '%s\n' "${CARELESS_TEST_DASHBOARD_URL}" > "${CARELESS_INSTALL_ROOT}/var/lib/careless-tunnel/dashboard.url"
fi
exit 0
EOF

cat > "${MOCK_SRC}/caddy" <<'EOF'
#!/usr/bin/env bash
printf 'caddy %s\n' "$*" >> "${CARELESS_TEST_LOG}"
if [[ "${1:-}" == "validate" ]]; then
  exit "${CARELESS_TEST_CADDY_VALIDATE_RC:-0}"
fi
exit 0
EOF

# `nginx -t` snapshots the managed config it validates (one file per call).
cat > "${MOCK_SRC}/nginx" <<'EOF'
#!/usr/bin/env bash
printf 'nginx %s\n' "$*" >> "${CARELESS_TEST_LOG}"
conf="${CARELESS_INSTALL_ROOT}/etc/nginx/conf.d/careless-tunnel.conf"
if [[ "$*" == "-t" && -n "${CARELESS_TEST_NGINX_SNAPSHOTS:-}" && -f "${conf}" ]]; then
  mkdir -p "${CARELESS_TEST_NGINX_SNAPSHOTS}"
  count="$(find "${CARELESS_TEST_NGINX_SNAPSHOTS}" -type f | wc -l | tr -d ' ')"
  cp "${conf}" "${CARELESS_TEST_NGINX_SNAPSHOTS}/$((count + 1)).conf"
fi
exit "${CARELESS_TEST_NGINX_RC:-0}"
EOF

# `certbot certonly --cert-name <host>` issues a fake certificate unless the
# test makes it fail (CARELESS_TEST_CERTBOT_RC) or lie (..._NO_CERT).
cat > "${MOCK_SRC}/certbot" <<'EOF'
#!/usr/bin/env bash
printf 'certbot %s\n' "$*" >> "${CARELESS_TEST_LOG}"
rc="${CARELESS_TEST_CERTBOT_RC:-0}"
if [[ "${rc}" == "0" && "${CARELESS_TEST_CERTBOT_NO_CERT:-0}" != "1" ]]; then
  prev=""
  for arg in "$@"; do
    if [[ "${prev}" == "--cert-name" ]]; then
      live="${CARELESS_INSTALL_ROOT}/etc/letsencrypt/live/${arg}"
      mkdir -p "${live}"
      printf 'cert\n' > "${live}/fullchain.pem"
      printf 'key\n' > "${live}/privkey.pem"
    fi
    prev="${arg}"
  done
fi
exit "${rc}"
EOF

# `id careless-tunnel` reports the service user as present only when asked to;
# every other invocation (e.g. `id -u`) is delegated to the real tool.
cat > "${MOCK_SRC}/id" <<'EOF'
#!/usr/bin/env bash
if [[ $# -eq 1 && "$1" == "careless-tunnel" ]]; then
  [[ "${CARELESS_TEST_USER_EXISTS:-0}" == "1" ]] && exit 0
  exit 1
fi
exec /usr/bin/id "$@"
EOF
chmod 0755 "${MOCK_SRC}"/*

make_mock_dir() {
  local dir="$1"
  shift
  mkdir -p "${dir}"
  local tool
  for tool in "$@"; do
    cp "${MOCK_SRC}/${tool}" "${dir}/${tool}"
  done
}

MOCK_BASE="${WORK_DIR}/mock-base"
MOCK_CADDY="${WORK_DIR}/mock-caddy"
MOCK_NGINX="${WORK_DIR}/mock-nginx"
MOCK_NGINX_NO_CERTBOT="${WORK_DIR}/mock-nginx-no-certbot"
make_mock_dir "${MOCK_BASE}" systemctl useradd userdel ufw id
make_mock_dir "${MOCK_CADDY}" systemctl useradd userdel ufw id caddy
make_mock_dir "${MOCK_NGINX}" systemctl useradd userdel ufw id nginx certbot
make_mock_dir "${MOCK_NGINX_NO_CERTBOT}" systemctl useradd userdel ufw id nginx
MOCK_CHOWN="${WORK_DIR}/mock-chown"
make_mock_dir "${MOCK_CHOWN}" systemctl useradd userdel ufw id chown

# ---------------------------------------------------------------------------
# Release fixtures
TAG="v0.3.0"
TARGET="x86_64-unknown-linux-gnu"
PKG_NAME="careless-tunnel-${TAG}-${TARGET}"
ARCHIVE_NAME="${PKG_NAME}.tar.gz"

make_stage() {
  local stage_root="$1"
  local pkg="$2"
  mkdir -p "${stage_root}/${pkg}"
  cat > "${stage_root}/${pkg}/careless-tunnel" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "serve" && "${2:-}" == "--help" && -n "${FAKE_SERVE_ADVERTISES:-}" ]]; then
  # A release after v0.3.0: `serve` can advertise domains and proxied ports.
  printf -- '      --domain <HOST>\n      --https-proxy <HOST:PORT>\n'
  exit 0
fi
if [[ "${1:-}" == "generate-token" ]]; then
  # 43-char URL-safe token with per-invocation entropy
  LC_ALL=C tr -dc 'A-Za-z0-9_-' </dev/urandom | head -c 43 || true
  printf '\n'
  exit 0
fi
printf 'careless-tunnel 0.3.0\n'
EOF
  chmod 0755 "${stage_root}/${pkg}/careless-tunnel"
  printf 'readme\n' > "${stage_root}/${pkg}/README.md"
  printf 'license\n' > "${stage_root}/${pkg}/LICENSE"
  printf 'notices\n' > "${stage_root}/${pkg}/THIRD_PARTY_NOTICES.txt"
}

# publish_release <release-dir> <archive> [extra SHA256SUMS lines file] [tag]
# Creates both latest/download/ and download/<tag>/ trees.
publish_release() {
  local dir="$1"
  local archive="$2"
  local extra="${3:-}"
  local tag="${4:-${TAG}}"
  local archive_name="careless-tunnel-${tag}-${TARGET}.tar.gz"
  local sha
  sha="$(compute_sha256 "${archive}")"
  local sub
  for sub in "latest/download" "download/${tag}"; do
    mkdir -p "${dir}/${sub}"
    cp "${archive}" "${dir}/${sub}/${archive_name}"
    printf '%s  ./%s\n' "${sha}" "${archive_name}" > "${dir}/${sub}/SHA256SUMS"
    if [[ -n "${extra}" ]]; then
      cat "${extra}" >> "${dir}/${sub}/SHA256SUMS"
    fi
  done
}

GOOD_STAGE="${WORK_DIR}/stage-good"
make_stage "${GOOD_STAGE}" "${PKG_NAME}"
GOOD_ARCHIVE="${WORK_DIR}/good.tar.gz"
tar -C "${GOOD_STAGE}" -czf "${GOOD_ARCHIVE}" "${PKG_NAME}"
RELEASE_DIR="${WORK_DIR}/releases"
publish_release "${RELEASE_DIR}" "${GOOD_ARCHIVE}"

# Tampered: archive bytes changed after SHA256SUMS was generated.
TAMPERED_DIR="${WORK_DIR}/tampered-releases"
publish_release "${TAMPERED_DIR}" "${GOOD_ARCHIVE}"
printf 'tampered-bytes' >> "${TAMPERED_DIR}/latest/download/${ARCHIVE_NAME}"
printf 'tampered-bytes' >> "${TAMPERED_DIR}/download/${TAG}/${ARCHIVE_NAME}"

# Pinned-only mirror: no latest/ tree at all.
PINNED_DIR="${WORK_DIR}/pinned-releases"
mkdir -p "${PINNED_DIR}/download/${TAG}"
cp "${RELEASE_DIR}/download/${TAG}/${ARCHIVE_NAME}" "${RELEASE_DIR}/download/${TAG}/SHA256SUMS" \
  "${PINNED_DIR}/download/${TAG}/"

# Duplicate exact entry for the archive.
DUP_DIR="${WORK_DIR}/dup-releases"
publish_release "${DUP_DIR}" "${GOOD_ARCHIVE}"
DUP_LINE="$(cat "${DUP_DIR}/download/${TAG}/SHA256SUMS")"
printf '%s\n' "${DUP_LINE}" >> "${DUP_DIR}/download/${TAG}/SHA256SUMS"

# Latest manifest listing two versions for the same target.
TWO_VERSIONS_EXTRA="${WORK_DIR}/two-versions.txt"
printf '%s  ./careless-tunnel-v0.3.1-%s.tar.gz\n' "$(printf '%064d' 0)" "${TARGET}" > "${TWO_VERSIONS_EXTRA}"
TWO_DIR="${WORK_DIR}/two-version-releases"
publish_release "${TWO_DIR}" "${GOOD_ARCHIVE}" "${TWO_VERSIONS_EXTRA}"

# Binary member is a symlink.
SYMLINK_STAGE="${WORK_DIR}/stage-symlink"
mkdir -p "${SYMLINK_STAGE}/${PKG_NAME}"
ln -s /bin/sh "${SYMLINK_STAGE}/${PKG_NAME}/careless-tunnel"
SYMLINK_ARCHIVE="${WORK_DIR}/symlink.tar.gz"
tar -C "${SYMLINK_STAGE}" -czf "${SYMLINK_ARCHIVE}" "${PKG_NAME}"
SYMLINK_DIR="${WORK_DIR}/symlink-releases"
publish_release "${SYMLINK_DIR}" "${SYMLINK_ARCHIVE}"

# Archive with a `..` traversal member (stored verbatim with -P).
DOTDOT_STAGE="${WORK_DIR}/stage-dotdot"
make_stage "${DOTDOT_STAGE}" "${PKG_NAME}"
printf 'evil\n' > "${DOTDOT_STAGE}/evil"
DOTDOT_ARCHIVE="${WORK_DIR}/dotdot.tar.gz"
(cd "${DOTDOT_STAGE}" && tar -P -czf "${DOTDOT_ARCHIVE}" "${PKG_NAME}" "${PKG_NAME}/../evil")
DOTDOT_DIR="${WORK_DIR}/dotdot-releases"
publish_release "${DOTDOT_DIR}" "${DOTDOT_ARCHIVE}"

# Archive with an unexpected extra member.
EXTRA_STAGE="${WORK_DIR}/stage-extra"
make_stage "${EXTRA_STAGE}" "${PKG_NAME}"
printf 'surprise\n' > "${EXTRA_STAGE}/${PKG_NAME}/postinst.sh"
EXTRA_ARCHIVE="${WORK_DIR}/extra.tar.gz"
tar -C "${EXTRA_STAGE}" -czf "${EXTRA_ARCHIVE}" "${PKG_NAME}"
EXTRA_DIR="${WORK_DIR}/extra-releases"
publish_release "${EXTRA_DIR}" "${EXTRA_ARCHIVE}"

# A hard link member (LICENSE linked to README.md).
HARDLINK_STAGE="${WORK_DIR}/stage-hardlink"
make_stage "${HARDLINK_STAGE}" "${PKG_NAME}"
rm -f "${HARDLINK_STAGE}/${PKG_NAME}/LICENSE"
ln "${HARDLINK_STAGE}/${PKG_NAME}/README.md" "${HARDLINK_STAGE}/${PKG_NAME}/LICENSE"
HARDLINK_ARCHIVE="${WORK_DIR}/hardlink.tar.gz"
tar -C "${HARDLINK_STAGE}" -czf "${HARDLINK_ARCHIVE}" "${PKG_NAME}"
HARDLINK_DIR="${WORK_DIR}/hardlink-releases"
publish_release "${HARDLINK_DIR}" "${HARDLINK_ARCHIVE}"

# More members than the installer is willing to list.
MANY_STAGE="${WORK_DIR}/stage-many"
make_stage "${MANY_STAGE}" "${PKG_NAME}"
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
  printf 'x\n' > "${MANY_STAGE}/${PKG_NAME}/extra-${n}.txt"
done
MANY_ARCHIVE="${WORK_DIR}/many.tar.gz"
tar -C "${MANY_STAGE}" -czf "${MANY_ARCHIVE}" "${PKG_NAME}"
MANY_DIR="${WORK_DIR}/many-releases"
publish_release "${MANY_DIR}" "${MANY_ARCHIVE}"

# A release older than the owner role's --config support (v0.3.0).
OLD_TAG="v0.2.1"
OLD_PKG="careless-tunnel-${OLD_TAG}-${TARGET}"
OLD_STAGE="${WORK_DIR}/stage-old"
make_stage "${OLD_STAGE}" "${OLD_PKG}"
OLD_ARCHIVE="${WORK_DIR}/old.tar.gz"
tar -C "${OLD_STAGE}" -czf "${OLD_ARCHIVE}" "${OLD_PKG}"
OLD_DIR="${WORK_DIR}/old-releases"
publish_release "${OLD_DIR}" "${OLD_ARCHIVE}" "" "${OLD_TAG}"

export CARELESS_SKIP_CHOWN=1
export CARELESS_DASHBOARD_WAIT_SECS=0
export CARELESS_ARCH="x86_64"
export CARELESS_TEST_LOG="${MOCK_LOG}"
unset CARELESS_TUNNEL_TOKEN GITHUB_TOKEN CARELESS_OS || true

OUT_FILE="${WORK_DIR}/stdout.txt"
ERR_FILE="${WORK_DIR}/stderr.txt"
OUT=""
ERR=""
RC=0

# run_install <root> <release-dir> <mock-dir> [installer args...]
# Extra environment can be passed with `env` style prefixes through RUN_ENV.
RUN_ENV=()
run_install() {
  local root="$1"
  local releases="$2"
  local mock="$3"
  shift 3
  mkdir -p "${root}"
  : > "${MOCK_LOG}"
  RC=0
  env ${RUN_ENV[@]+"${RUN_ENV[@]}"} \
    CARELESS_INSTALL_ROOT="${root}" \
    CARELESS_RELEASE_BASE_URL="file://${releases}" \
    CARELESS_MOCK_BIN="${mock}" \
    bash "${INSTALLER}" "$@" > "${OUT_FILE}" 2> "${ERR_FILE}" || RC=$?
  OUT="$(cat "${OUT_FILE}")"
  ERR="$(cat "${ERR_FILE}")"
  RUN_ENV=()
}

expect_success() {
  if [[ "${RC}" -ne 0 ]]; then
    printf 'stdout:\n%s\nstderr:\n%s\n' "${OUT}" "${ERR}" >&2
    fail "$1 (exit ${RC})"
  fi
  pass "$1"
}

expect_failure() {
  if [[ "${RC}" -eq 0 ]]; then
    printf 'stdout:\n%s\nstderr:\n%s\n' "${OUT}" "${ERR}" >&2
    fail "$1 (unexpected success)"
  fi
  pass "$1"
}

token_of() {
  local env_file="$1"
  local line
  line="$(cat "${env_file}")"
  printf '%s' "${line#CARELESS_TUNNEL_TOKEN=}"
}

assert_token_hidden() {
  local token="$1"
  local context="$2"
  shift 2
  assert_not_contains "${OUT}" "${token}" "${context}: token absent from stdout"
  assert_not_contains "${ERR}" "${token}" "${context}: token absent from stderr"
  local unit
  for unit in "$@"; do
    if [[ -f "${unit}" ]]; then
      assert_not_contains "$(cat "${unit}")" "${token}" "${context}: token absent from $(basename "${unit}")"
    fi
  done
}

# ---------------------------------------------------------------------------
printf 'Test 1: Fresh server install with --domain and --ufw\n'
ROOT1="${WORK_DIR}/root1"
run_install "${ROOT1}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --domain dnd.example.com --ufw
expect_success "fresh server install succeeds"

if [[ -x "${ROOT1}/usr/local/bin/careless-tunnel" ]]; then pass "binary installed and executable"; else fail "binary missing"; fi
assert_eq "$(file_mode "${ROOT1}/usr/local/bin/careless-tunnel")" "755" "binary mode is 755"
assert_eq "$(file_mode "${ROOT1}/etc/careless-tunnel")" "750" "config dir mode is 750"
assert_eq "$(file_mode "${ROOT1}/etc/careless-tunnel/tunnel.env")" "600" "tunnel.env mode is 600 (root-only)"
assert_absent "${ROOT1}/usr/local/bin/README.md" "only the binary member was extracted"
assert_absent "${ROOT1}/usr/local/bin/THIRD_PARTY_NOTICES.txt" "notices member is accepted but not extracted"

ENV1="$(cat "${ROOT1}/etc/careless-tunnel/tunnel.env")"
TOKEN1="$(token_of "${ROOT1}/etc/careless-tunnel/tunnel.env")"
if [[ ${#TOKEN1} -ge 32 ]]; then pass "generated token has >= 32 bytes"; else fail "token too short"; fi

SERVER_UNIT1="${ROOT1}/etc/systemd/system/careless-tunnel-server.service"
UNIT1="$(cat "${SERVER_UNIT1}")"
assert_contains "${UNIT1}" "ExecStart=/usr/local/bin/careless-tunnel serve --bind 0.0.0.0:9000 --http-bind 0.0.0.0:80 --tls-bind 0.0.0.0:443" "server unit enables http and tls bind"
assert_contains "${UNIT1}" "AmbientCapabilities=CAP_NET_BIND_SERVICE" "server unit adds AmbientCapabilities"
assert_contains "${UNIT1}" "CapabilityBoundingSet=CAP_NET_BIND_SERVICE" "server unit adds CapabilityBoundingSet"
assert_contains "${UNIT1}" "NoNewPrivileges=true" "server unit hardened with NoNewPrivileges"
assert_contains "${UNIT1}" "EnvironmentFile=/etc/careless-tunnel/tunnel.env" "server unit reads token from EnvironmentFile"

LOG1="$(cat "${MOCK_LOG}")"
assert_contains "${LOG1}" "systemctl daemon-reload" "systemctl daemon-reload invoked"
assert_contains "${LOG1}" "systemctl enable careless-tunnel-server" "systemctl enable invoked"
assert_contains "${LOG1}" "systemctl restart careless-tunnel-server" "systemctl restart invoked"
assert_contains "${LOG1}" "systemctl is-active --quiet careless-tunnel-server" "systemctl is-active verified"
assert_contains "${LOG1}" "ufw allow 9000/udp" "ufw allows QUIC UDP port"
assert_contains "${LOG1}" "ufw allow 80/tcp" "ufw allows HTTP listener port 80"
assert_contains "${LOG1}" "ufw allow 443/tcp" "ufw allows TLS listener port 443"
assert_contains "${LOG1}" "useradd --system" "service user created through mocked useradd"

assert_contains "${OUT}" "--role owner" "prints copy-paste owner command"
assert_contains "${OUT}" "--token-file /path/to/tunnel.token" "owner command reads token from a file"
assert_contains "${OUT}" "sudo grep '^CARELESS_TUNNEL_TOKEN=' /etc/careless-tunnel/tunnel.env | cut -d= -f2-" "prints where to copy the token from"
assert_contains "${OUT}" "--server dnd.example.com:9000" "owner command targets configured domain"
assert_contains "${OUT}" "domain:dnd.example.com:30000 tcp:25565" "owner command uses domain: when both listeners are enabled"
assert_contains "${OUT}" "--version ${TAG}" "owner command pins the resolved release tag"
assert_contains "${OUT}" "releases/download/${TAG}/install.sh" "owner command uses the pinned installer URL"
assert_contains "${OUT}" "NOT a" "notes that --domain is not an allowlist"
assert_contains "${OUT}" "/etc/careless-tunnel/tunnel.env (0600 root:root)" "summary states the root-only token file mode"
assert_not_contains "${OUT}" "--repo" "default repo is not repeated"
assert_not_contains "${OUT}" "sudo CARELESS_TUNNEL_TOKEN=" "no inline token assignment in owner command"
assert_token_hidden "${TOKEN1}" "fresh install" "${SERVER_UNIT1}"

# ---------------------------------------------------------------------------
printf 'Test 2: Default server install (no domains, no low ports)\n'
ROOT2="${WORK_DIR}/root2"
run_install "${ROOT2}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server
expect_success "default server install succeeds"
UNIT2="$(cat "${ROOT2}/etc/systemd/system/careless-tunnel-server.service")"
assert_contains "${UNIT2}" "ExecStart=/usr/local/bin/careless-tunnel serve --bind 0.0.0.0:9000" "default server unit uses bind 9000 only"
assert_not_contains "${UNIT2}" "--http-bind" "default server unit omits --http-bind"
assert_not_contains "${UNIT2}" "CAP_NET_BIND_SERVICE" "default server unit omits CAP_NET_BIND_SERVICE"
assert_not_contains "${UNIT2}" "--status-bind" "default server unit enables no admin API"
assert_not_contains "${UNIT2}" "--invite-bind" "default server unit enables no invite endpoint"
assert_not_contains "${OUT}" "careless-tunnel invite" "no invite one-liner without invite endpoints"
assert_contains "${OUT}" "--expose \"tcp:25565\"" "raw-only server prints a tcp: example"
assert_token_hidden "$(token_of "${ROOT2}/etc/careless-tunnel/tunnel.env")" "default install" \
  "${ROOT2}/etc/systemd/system/careless-tunnel-server.service"

# ---------------------------------------------------------------------------
printf 'Test 3: Tampered tarball aborts before installing\n'
ROOT3="${WORK_DIR}/root3"
run_install "${ROOT3}" "${TAMPERED_DIR}" "${MOCK_BASE}" --role server
expect_failure "tampered tarball rejected"
assert_contains "${ERR}" "SHA-256 mismatch" "tampered tarball reports SHA-256 mismatch"
assert_absent "${ROOT3}/usr/local/bin/careless-tunnel" "tampered tarball did not install binary"
assert_absent "${ROOT3}/etc/systemd/system/careless-tunnel-server.service" "tampered tarball did not write unit"

# ---------------------------------------------------------------------------
printf 'Test 4: Upgrade preserves token and restarts; --rotate-token rotates and restarts\n'
# An older installer left the token file group-readable (0640).
chmod 0640 "${ROOT1}/etc/careless-tunnel/tunnel.env"
run_install "${ROOT1}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --domain dnd.example.com
expect_success "upgrade succeeds"
assert_eq "$(cat "${ROOT1}/etc/careless-tunnel/tunnel.env")" "${ENV1}" "upgrade preserves existing token"
assert_eq "$(file_mode "${ROOT1}/etc/careless-tunnel/tunnel.env")" "600" "upgrade tightens a preserved 0640 token file to 0600"
assert_contains "$(cat "${MOCK_LOG}")" "systemctl restart careless-tunnel-server" "upgrade restarts the running server"
assert_contains "${OUT}" "existing token preserved" "upgrade reports preserved token"
assert_token_hidden "${TOKEN1}" "upgrade" "${SERVER_UNIT1}"

run_install "${ROOT1}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --domain dnd.example.com --rotate-token
expect_success "--rotate-token succeeds"
ROTATED_TOKEN="$(token_of "${ROOT1}/etc/careless-tunnel/tunnel.env")"
if [[ "${ROTATED_TOKEN}" != "${TOKEN1}" && ${#ROTATED_TOKEN} -ge 32 ]]; then
  pass "--rotate-token generates a new token"
else
  fail "--rotate-token kept old token"
fi
assert_contains "$(cat "${MOCK_LOG}")" "systemctl restart careless-tunnel-server" "--rotate-token restarts the running server"
assert_contains "${OUT}" "token rotated" "--rotate-token reports rotation"
assert_token_hidden "${ROTATED_TOKEN}" "rotate (new token)" "${SERVER_UNIT1}"
assert_token_hidden "${TOKEN1}" "rotate (old token)" "${SERVER_UNIT1}"

# ---------------------------------------------------------------------------
printf 'Test 5: Fresh owner install with CARELESS_TUNNEL_TOKEN\n'
ROOT5="${WORK_DIR}/root5"
OWNER_TOKEN="abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT5}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose "domain:dnd.example.com:30000 tcp:25565"
expect_success "owner install succeeds"
if [[ -x "${ROOT5}/usr/local/bin/careless-tunnel" ]]; then pass "owner binary installed"; else fail "owner binary missing"; fi
assert_eq "$(file_mode "${ROOT5}/etc/careless-tunnel/tunnel.env")" "600" "owner tunnel.env mode is 600 (root-only)"
assert_eq "$(cat "${ROOT5}/etc/careless-tunnel/tunnel.env")" "CARELESS_TUNNEL_TOKEN=${OWNER_TOKEN}" "owner token written accurately"
OWNER_UNIT5="${ROOT5}/etc/systemd/system/careless-tunnel-owner.service"
UNIT5="$(cat "${OWNER_UNIT5}")"
assert_contains "${UNIT5}" "User=careless-tunnel" "owner unit runs as careless-tunnel user"
assert_contains "${UNIT5}" "ExecStart=/usr/local/bin/careless-tunnel --server dnd.example.com:9000 --config /var/lib/careless-tunnel/mappings.json" "owner ExecStart loads its mappings with --config (no specs on the command line)"
assert_not_contains "${UNIT5}" "tcp:25565" "owner ExecStart carries no --expose specs"
assert_contains "${UNIT5}" "StateDirectory=careless-tunnel" "owner unit declares StateDirectory"
assert_contains "${UNIT5}" "--config /var/lib/careless-tunnel/mappings.json" "owner ExecStart passes --config mappings path"
MAPPINGS5="$(cat "${ROOT5}/var/lib/careless-tunnel/mappings.json")"
assert_contains "${MAPPINGS5}" '"version": 1' "owner mappings.json has version"
assert_contains "${MAPPINGS5}" '"spec": "domain:dnd.example.com:30000"' "owner mappings.json seeded with domain spec"
assert_contains "${MAPPINGS5}" '"spec": "tcp:25565"' "owner mappings.json seeded with tcp spec"
assert_contains "${OUT}" "http://127.0.0.1:24532" "owner install output shows dashboard URL"
LOG5="$(cat "${MOCK_LOG}")"
assert_contains "${LOG5}" "systemctl enable careless-tunnel-owner" "owner service enabled"
assert_contains "${LOG5}" "systemctl restart careless-tunnel-owner" "owner service restarted"
assert_contains "${LOG5}" "systemctl is-active --quiet careless-tunnel-owner" "owner service verified active"
assert_contains "${OUT}" "careless-tunnel is installed and running" "owner completion message printed"
assert_contains "${OUT}" "the dashboard has not confirmed it is up yet; if the page does not load, check: sudo journalctl -u careless-tunnel-owner -n 50" \
  "an unconfirmed dashboard is called out"
assert_token_hidden "${OWNER_TOKEN}" "owner install" "${OWNER_UNIT5}"

printf 'Test 5a: Owner re-run keeps dashboard mappings; dashboard readiness banners\n'
EDITED_MAPPINGS=$'{\n  "version": 1,\n  "mappings": [\n    {\n      "spec": "tcp:4000"\n    }\n  ]\n}'
printf '%s\n' "${EDITED_MAPPINGS}" > "${ROOT5}/var/lib/careless-tunnel/mappings.json"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}" CARELESS_TEST_DASHBOARD_URL="http://127.0.0.1:24532")
run_install "${ROOT5}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose "tcp:25565 udp:25565"
expect_success "owner re-run succeeds"
assert_eq "$(cat "${ROOT5}/var/lib/careless-tunnel/mappings.json")" "${EDITED_MAPPINGS}" "owner re-run keeps the dashboard-edited mappings"
assert_contains "${OUT}" "kept your saved mappings" "owner re-run explains that --expose was not re-applied"
EXPECTED_BANNER=$'================================================================\n  careless-tunnel is installed and running!\n\n  Open this URL in your browser to view & manage domains/ports:\n    http://127.0.0.1:24532\n================================================================'
if [[ "${OUT}" == *"${EXPECTED_BANNER}" ]]; then
  pass "confirmed default dashboard URL prints the unchanged banner last"
else
  printf '%s\n' "${OUT}" >&2
  fail "confirmed default dashboard URL must end with the standard banner"
fi
assert_not_contains "${OUT}" "has not confirmed" "a confirmed dashboard prints no warning"

RUN_ENV=(CARELESS_TEST_DASHBOARD_URL="http://127.0.0.1:24600")
run_install "${ROOT5}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose "tcp:25565"
expect_success "owner re-run with a reported dashboard port"
assert_contains "${OUT}" $'Open this URL in your browser to view & manage domains/ports:\n    http://127.0.0.1:24600' "banner shows the URL the owner reported"
assert_contains "${OUT}" "ssh -L 24600:127.0.0.1:24600" "SSH hint follows the reported port"
assert_not_contains "${OUT}" "24532" "the default port is not shown when another one was reported"

RUN_ENV=(CARELESS_TEST_DASHBOARD_URL="headless")
run_install "${ROOT5}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose "tcp:25565"
expect_success "owner re-run in headless mode"
assert_contains "${OUT}" "runs headless" "headless owner gets the headless banner"
assert_contains "${OUT}" "sudo journalctl -u careless-tunnel-owner -n 50" "headless banner points at the journal"
assert_not_contains "${OUT}" "Open this URL" "headless owner is not sent to a dashboard URL"
assert_not_contains "${OUT}" "ssh -L" "headless owner gets no SSH tunnel hint"

# A stale report from an earlier start is removed before the restart.
printf 'headless\n' > "${ROOT5}/var/lib/careless-tunnel/dashboard.url"
run_install "${ROOT5}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose "tcp:25565"
expect_success "owner re-run without a dashboard report"
assert_not_contains "${OUT}" "runs headless" "a stale dashboard report is ignored"
assert_contains "${OUT}" "has not confirmed it is up yet" "missing report prints the note"
assert_contains "${OUT}" "    http://127.0.0.1:24532" "missing report falls back to the default URL"

for bad_url in "http://203.0.113.5:24532" "https://127.0.0.1:24532" "http://127.0.0.1:24532/x?token=abc"; do
  RUN_ENV=(CARELESS_TEST_DASHBOARD_URL="${bad_url}")
  run_install "${ROOT5}" "${RELEASE_DIR}" "${MOCK_BASE}" \
    --role owner --server dnd.example.com:9000 --expose "tcp:25565"
  expect_success "owner re-run with a non-loopback dashboard report (${bad_url})"
  assert_not_contains "${OUT}" "${bad_url}" "a non-loopback dashboard report is never printed (${bad_url})"
  assert_contains "${OUT}" "has not confirmed it is up yet" "a rejected dashboard report counts as unconfirmed (${bad_url})"
done

printf 'Test 5b: Owner uninstall keeps the mappings; --purge removes them\n'
run_install "${ROOT5}" "${RELEASE_DIR}" "${MOCK_BASE}" --role owner --uninstall
expect_success "owner uninstall succeeds"
assert_absent "${OWNER_UNIT5}" "owner uninstall removed the unit"
assert_exists "${ROOT5}/var/lib/careless-tunnel/mappings.json" "plain --uninstall keeps /var/lib/careless-tunnel"
assert_contains "${OUT}" "pass --purge to remove them" "uninstall explains how to remove the mappings"
run_install "${ROOT5}" "${RELEASE_DIR}" "${MOCK_BASE}" --role owner --purge
expect_success "owner purge succeeds"
assert_absent "${ROOT5}/var/lib/careless-tunnel" "--role owner --purge removes /var/lib/careless-tunnel"
assert_absent "${ROOT5}/etc/careless-tunnel" "--role owner --purge removes the token as the last role"

printf 'Test 5c: Ownership handover of the owner state (any systemd version)\n'
ROOT5D="${WORK_DIR}/root5d"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}" CARELESS_SKIP_CHOWN=0 CARELESS_TEST_USER_EXISTS=1)
run_install "${ROOT5D}" "${RELEASE_DIR}" "${MOCK_CHOWN}" \
  --role owner --server dnd.example.com:9000 --expose "tcp:25565"
expect_success "owner install with chown succeeds"
STATE5D="${ROOT5D}/var/lib/careless-tunnel"
assert_eq "$(file_mode "${STATE5D}/mappings.json")" "600" "mappings.json is 0600"
assert_eq "$(file_mode "${STATE5D}")" "700" "state dir is 0700"
assert_eq "$(file_mode "${ROOT5D}/etc/careless-tunnel/tunnel.env")" "600" "token file is 0600"
CHOWN_ROOT_STATE="$(line_of "chown -h root:root ${STATE5D}" "${MOCK_LOG}")"
CHOWN_TMP_MAPPINGS="$(line_of "chown -h careless-tunnel:careless-tunnel ${STATE5D}/.mappings.json.tmp." "${MOCK_LOG}")"
CHOWN_USER_STATE="$(grep -nxF -- "chown -h careless-tunnel:careless-tunnel ${STATE5D}" "${MOCK_LOG}" | head -n 1 | cut -d: -f1)"
if (( CHOWN_ROOT_STATE > 0 && CHOWN_TMP_MAPPINGS > CHOWN_ROOT_STATE && ${CHOWN_USER_STATE:-0} > CHOWN_TMP_MAPPINGS )); then
  pass "state dir reclaimed by root, staged mappings handed over, then the dir handed over"
else
  cat "${MOCK_LOG}" >&2
  fail "unexpected chown order (${CHOWN_ROOT_STATE}, ${CHOWN_TMP_MAPPINGS}, ${CHOWN_USER_STATE:-0})"
fi
assert_contains "$(cat "${MOCK_LOG}")" "chown -h root:root ${ROOT5D}/etc/careless-tunnel/.tunnel.env.tmp." "token file is owned by root:root"
assert_not_contains "$(cat "${MOCK_LOG}")" "chown root" "chown is never run without -h"

ROOT5E="${WORK_DIR}/root5e"
mkdir -p "${ROOT5E}/var/lib" "${WORK_DIR}/elsewhere"
ln -s "${WORK_DIR}/elsewhere" "${ROOT5E}/var/lib/careless-tunnel"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT5E}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose "tcp:25565"
expect_failure "symlinked owner state dir is refused"
assert_contains "${ERR}" "is a symbolic link" "symlinked state dir is explained"
assert_absent "${WORK_DIR}/elsewhere/mappings.json" "nothing written through the symlink"

printf 'Test 5d: The owner role refuses releases older than v0.3.0\n'
ROOT5F="${WORK_DIR}/root5f"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT5F}" "${OLD_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose "tcp:25565"
expect_failure "owner refuses latest = v0.2.1"
assert_contains "${ERR}" "needs careless-tunnel v0.3.0 or newer" "old owner release refusal is explained"
assert_absent "${ROOT5F}/usr/local/bin/careless-tunnel" "old owner release installed nothing"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT5F}" "${OLD_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose "tcp:25565" --version v0.2.1 --dry-run
expect_failure "owner dry-run refuses a pinned v0.2.1"
run_install "${ROOT5F}" "${OLD_DIR}" "${MOCK_BASE}" --role server
expect_success "the server role still installs v0.2.1"

printf 'Test 5e: Owner install with --token-file\n'
ROOT5B="${WORK_DIR}/root5b"
TOKEN_FILE_5B="${WORK_DIR}/owner.token"
FILE_TOKEN="zyxwvutsrqponmlkjihgfedcba9876543210-_.~+/="
printf '# copied from the server\nCARELESS_TUNNEL_TOKEN=%s\n' "${FILE_TOKEN}" > "${TOKEN_FILE_5B}"
run_install "${ROOT5B}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --token-file "${TOKEN_FILE_5B}" --server "[2001:db8::1]:9000" --expose "tcp:25565"
expect_success "owner install from --token-file succeeds"
assert_eq "$(cat "${ROOT5B}/etc/careless-tunnel/tunnel.env")" "CARELESS_TUNNEL_TOKEN=${FILE_TOKEN}" "token file value stored"
assert_token_hidden "${FILE_TOKEN}" "owner --token-file" "${ROOT5B}/etc/systemd/system/careless-tunnel-owner.service"

# ---------------------------------------------------------------------------
printf 'Test 6: Injection and malformed input rejection\n'
ROOT6="${WORK_DIR}/root6"

reject_case() {
  local label="$1"
  shift
  RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
  run_install "${ROOT6}" "${RELEASE_DIR}" "${MOCK_BASE}" "$@"
  if [[ "${RC}" -eq 0 ]]; then
    printf 'stdout:\n%s\n' "${OUT}" >&2
    fail "expected rejection for ${label}"
  fi
  pass "rejected ${label}"
}

reject_case "semicolon injection in --domain" --role server --domain 'dnd.example.com;id'
reject_case "newline injection in --domain" --role server --domain $'dnd.example.com\nExecStart=/bin/sh'
reject_case "IP literal in --domain" --role server --domain '127.0.0.1'
reject_case "empty middle label in --domain" --role server --domain 'a..example.com'
reject_case "double trailing dot in --domain" --role server --domain 'foo.example.com..'
reject_case "leading dot in --domain" --role server --domain '.example.com'
reject_case "empty label in --https-proxy" --role server --https-proxy 'a..example.com:30000'
# shellcheck disable=SC2016 # literal injection payload
reject_case "command substitution in --bind" --role server --bind '$(id):9000'
reject_case "hostname in --bind" --role server --bind 'example.com:9000'
reject_case "octet > 255 in --bind" --role server --bind '256.0.0.1:9000'
reject_case "leading-zero octet in --bind" --role server --bind '01.2.3.4:9000'
reject_case "three-octet IPv4 in --bind" --role server --bind '1.2.3:9000'
reject_case "overlong port in --bind" --role server --bind '0.0.0.0:99999999999999999999'
reject_case "port 0 in --bind" --role server --bind '0.0.0.0:0'
reject_case "port 65536 in --bind" --role server --bind '0.0.0.0:65536'
reject_case "double :: in IPv6 --bind" --role server --bind '[1::2::3]:9000'
reject_case "5-digit IPv6 group in --bind" --role server --bind '[12345::]:9000'
reject_case "nine IPv6 groups in --bind" --role server --bind '[1:2:3:4:5:6:7:8:9]:9000'
reject_case "unbracketed IPv6 in --bind" --role server --bind '::1:9000'
reject_case "pipe injection in --http-bind" --role server --http-bind '0.0.0.0:80|id'
# shellcheck disable=SC2016 # literal injection payload
reject_case "backtick injection in --tls-bind" --role server --tls-bind '0.0.0.0:`443`'
reject_case "shell injection in --expose" --role owner --server dnd.example.com:9000 --expose 'tcp:25565;id'
reject_case "newline injection in --expose" --role owner --server dnd.example.com:9000 --expose $'tcp:25565\nUser=root'
reject_case "unsupported spec kind in --expose" --role owner --server dnd.example.com:9000 --expose 'token:abc'
reject_case "injection in --server" --role owner --server 'dnd.example.com:9000;id' --expose 'tcp:25565'
reject_case "empty label in --server" --role owner --server 'dnd..example.com:9000' --expose 'tcp:25565'
reject_case "invalid --target-ip" --role owner --server dnd.example.com:9000 --expose 'tcp:25565' --target-ip '999.1.1.1'
reject_case "monitor install (uninstall-only role)" --role monitor
RUN_ENV=(CARELESS_OS=Darwin)
run_install "${ROOT6}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server
expect_failure "non-Linux OS rejected before installing"
assert_contains "${ERR}" "Linux" "non-Linux rejection explains the requirement"
assert_absent "${ROOT6}/usr/local/bin/careless-tunnel" "rejected inputs never installed a binary"

RC=0
CARELESS_INSTALL_ROOT="${ROOT6}" \
  CARELESS_RELEASE_BASE_URL="https://mirror-user:mirror-secret@mirror.example.com/releases" \
  CARELESS_MOCK_BIN="${MOCK_BASE}" \
  bash "${INSTALLER}" --role server > "${OUT_FILE}" 2> "${ERR_FILE}" || RC=$?
OUT="$(cat "${OUT_FILE}")"
ERR="$(cat "${ERR_FILE}")"
expect_failure "credentials in CARELESS_RELEASE_BASE_URL rejected"
assert_not_contains "${OUT}${ERR}" "mirror-secret" "mirror credentials are never echoed"

printf 'Test 6b: Token validation for every source (value never echoed)\n'
ROOT6B="${WORK_DIR}/root6b"
reject_token_env() {
  local label="$1"
  local token="$2"
  RUN_ENV=(CARELESS_TUNNEL_TOKEN="${token}")
  run_install "${ROOT6B}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server
  expect_failure "server rejects env token with ${label}"
  assert_not_contains "${ERR}${OUT}" "${token}" "rejected env token (${label}) not echoed"
  assert_absent "${ROOT6B}/etc/careless-tunnel/tunnel.env" "rejected env token (${label}) not written"
}
BASE_TOKEN="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123"
reject_token_env "newline" "${BASE_TOKEN}"$'\nEXTRA=1'
reject_token_env "single quote" "${BASE_TOKEN}'quoted"
reject_token_env "space" "${BASE_TOKEN} spaced"
reject_token_env "dollar sign" "${BASE_TOKEN}\$HOME"
reject_token_env "fewer than 32 bytes" "short-token-123"

RUN_ENV=(CARELESS_TUNNEL_TOKEN="${BASE_TOKEN}'quoted")
run_install "${ROOT6B}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose 'tcp:25565'
expect_failure "owner rejects env token with a quote"

BAD_TOKEN_FILE="${WORK_DIR}/bad.token"
printf '%s"quoted\n' "${BASE_TOKEN}" > "${BAD_TOKEN_FILE}"
run_install "${ROOT6B}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --token-file "${BAD_TOKEN_FILE}"
expect_failure "--token-file with a quote is rejected"
assert_not_contains "${ERR}" "${BASE_TOKEN}" "rejected token-file value not echoed"

TWO_LINE_TOKEN_FILE="${WORK_DIR}/two-lines.token"
printf '%s\n%s\n' "${BASE_TOKEN}" "${BASE_TOKEN}" > "${TWO_LINE_TOKEN_FILE}"
run_install "${ROOT6B}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --token-file "${TWO_LINE_TOKEN_FILE}" --server dnd.example.com:9000 --expose 'tcp:25565'
expect_failure "--token-file with two token lines is rejected"
assert_absent "${ROOT6B}/usr/local/bin/careless-tunnel" "token errors abort before downloading"

GOOD_TOKEN_FILE="${WORK_DIR}/server.token"
printf '%s\n' "${BASE_TOKEN}" > "${GOOD_TOKEN_FILE}"
ROOT6C="${WORK_DIR}/root6c"
run_install "${ROOT6C}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --token-file "${GOOD_TOKEN_FILE}"
expect_success "server install with --token-file succeeds"
assert_eq "$(token_of "${ROOT6C}/etc/careless-tunnel/tunnel.env")" "${BASE_TOKEN}" "server token-file value stored"
assert_token_hidden "${BASE_TOKEN}" "server --token-file" "${ROOT6C}/etc/systemd/system/careless-tunnel-server.service"

# ---------------------------------------------------------------------------
printf 'Test 7: --dry-run writes zero files and prints no token\n'
ROOT7="${WORK_DIR}/root7"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT7}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --domain dnd.example.com --dry-run
expect_success "server dry-run succeeds"
assert_contains "${OUT}" "[dry-run]" "dry-run logs planned actions"
if [[ -z "$(ls -A "${ROOT7}")" ]]; then
  pass "dry-run performed zero writes"
else
  fail "dry-run wrote files into ${ROOT7}"
fi
assert_eq "$(cat "${MOCK_LOG}")" "" "dry-run invoked no system tools"
assert_token_hidden "${OWNER_TOKEN}" "server dry-run"

RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT7}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role owner --server dnd.example.com:9000 --expose 'tcp:25565' --dry-run
expect_success "owner dry-run succeeds"
assert_token_hidden "${OWNER_TOKEN}" "owner dry-run"

run_install "${ROOT7}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --bind '[::]:9000' --dry-run
expect_success "IPv6 unspecified bind accepted"
run_install "${ROOT7}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --bind '[::ffff:192.0.2.1]:9000' --dry-run
expect_success "IPv4-mapped IPv6 bind accepted"
run_install "${ROOT7}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --bind '[2001:db8:0:0:0:0:0:1]:9000' --dry-run
expect_success "full 8-group IPv6 bind accepted"
if [[ -z "$(ls -A "${ROOT7}")" ]]; then
  pass "all dry-runs performed zero writes"
else
  fail "dry-run wrote files into ${ROOT7}"
fi

# ---------------------------------------------------------------------------
printf 'Test 8: UFW rules follow the actual listener ports\n'
ROOT8="${WORK_DIR}/root8"
run_install "${ROOT8}" "${RELEASE_DIR}" "${MOCK_BASE}" \
  --role server --http-bind 0.0.0.0:8080 --tls-bind 127.0.0.1:8443 --ufw
expect_success "custom listener install succeeds"
LOG8="$(cat "${MOCK_LOG}")"
assert_contains "${LOG8}" "ufw allow 9000/udp" "ufw opens QUIC port"
assert_contains "${LOG8}" "ufw allow 8080/tcp" "ufw opens custom HTTP port 8080"
assert_not_contains "${LOG8}" "ufw allow 80/tcp" "ufw does not open unrelated port 80"
assert_not_contains "${LOG8}" "ufw allow 443/tcp" "ufw does not open unrelated port 443"
assert_not_contains "${LOG8}" "8443" "ufw skips loopback-only TLS listener"
UNIT8="$(cat "${ROOT8}/etc/systemd/system/careless-tunnel-server.service")"
assert_not_contains "${UNIT8}" "CAP_NET_BIND_SERVICE" "high custom ports need no CAP_NET_BIND_SERVICE"
assert_contains "${OUT}" "--expose \"domain:dnd.example.com:30000 tcp:25565\"" "both listeners enabled -> domain: example"

ROOT8B="${WORK_DIR}/root8b"
run_install "${ROOT8B}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --http-bind 0.0.0.0:8080 --ufw
expect_success "HTTP-only listener install succeeds"
assert_contains "${OUT}" "--expose \"http:dnd.example.com:30000 tcp:25565\"" "HTTP-only server prints an http: example"
assert_not_contains "${OUT}" "domain:" "HTTP-only server does not print domain:"

# ---------------------------------------------------------------------------
printf 'Test 9: Exact release resolution and archive inspection\n'
ROOT9="${WORK_DIR}/root9"
run_install "${ROOT9}" "${PINNED_DIR}" "${MOCK_BASE}" --role server --version "${TAG}"
expect_success "pinned --version ${TAG} installs from the tag URL"
assert_exists "${ROOT9}/usr/local/bin/careless-tunnel" "pinned install placed the binary"
run_install "${ROOT9}" "${PINNED_DIR}" "${MOCK_BASE}" --role server --version "${TAG#v}"
expect_success "pinned --version without v prefix resolves to ${TAG}"
run_install "${ROOT9}" "${PINNED_DIR}" "${MOCK_BASE}" --role server --version v0.3.1
expect_failure "missing pinned release fails"

check_rejected_release() {
  local label="$1"
  local releases="$2"
  local needle="$3"
  shift 3
  local root="${WORK_DIR}/root9-${label// /-}"
  run_install "${root}" "${releases}" "${MOCK_BASE}" --role server "$@"
  expect_failure "${label} aborts"
  assert_contains "${ERR}" "${needle}" "${label} explains the refusal"
  assert_absent "${root}/usr/local/bin/careless-tunnel" "${label} installed nothing"
}
check_rejected_release "duplicate manifest entry" "${DUP_DIR}" "exactly one SHA256SUMS entry" --version "${TAG}"
check_rejected_release "two latest versions" "${TWO_DIR}" "Expected exactly one"
check_rejected_release "symlink binary member" "${SYMLINK_DIR}" "Refusing to install"
check_rejected_release "dotdot member" "${DOTDOT_DIR}" "Refusing to install"
check_rejected_release "unexpected extra member" "${EXTRA_DIR}" "unexpected member"
check_rejected_release "hard link member" "${HARDLINK_DIR}" "has an unsupported type"
check_rejected_release "too many members" "${MANY_DIR}" "too many members"

# ---------------------------------------------------------------------------
printf 'Test 10: --https-proxy with Caddy\n'
ROOT10="${WORK_DIR}/root10"
mkdir -p "${ROOT10}/etc/caddy"
STOCK_CADDYFILE=$':80 {\n\troot * /usr/share/caddy\n\tfile_server\n}'
printf '%s\n' "${STOCK_CADDYFILE}" > "${ROOT10}/etc/caddy/Caddyfile"
run_install "${ROOT10}" "${RELEASE_DIR}" "${MOCK_CADDY}" --role server --https-proxy dnd.example.com:30000 --ufw
expect_success "Caddy proxy install succeeds"
SNIPPET10="${ROOT10}/etc/caddy/conf.d/careless-tunnel.caddy"
assert_contains "$(cat "${SNIPPET10}")" "reverse_proxy 127.0.0.1:30000" "Caddy snippet proxies to the configured port"
CADDYFILE10="$(cat "${ROOT10}/etc/caddy/Caddyfile")"
assert_contains "${CADDYFILE10}" "import /etc/caddy/conf.d/*.caddy" "Caddyfile gains managed conf.d import"
LOG10="$(cat "${MOCK_LOG}")"
assert_contains "${LOG10}" "caddy validate --config ${ROOT10}/etc/caddy/Caddyfile --adapter caddyfile" "Caddy config validated"
assert_contains "${LOG10}" "systemctl reload caddy" "Caddy reloaded"
assert_contains "${LOG10}" "ufw allow 80/tcp" "proxy mode opens 80/tcp"
assert_contains "${LOG10}" "ufw allow 443/tcp" "proxy mode opens 443/tcp"
assert_contains "${OUT}" "--expose \"tcp:30000\"" "owner command exposes the proxy's loopback port"
assert_not_contains "${OUT}" "tcp:25565" "owner command has no hardcoded tcp:25565 in proxy mode"
assert_contains "${OUT}" "--server dnd.example.com:9000" "proxy owner command targets the proxy host"
CADDY10="$(cat "${SNIPPET10}")"
assert_contains "${CADDY10}" "handle /_ct/* {" "Caddy routes /_ct/ (bootstrap scripts and redeem) separately"
assert_not_contains "${CADDY10}" "/_ct/install/" "Caddy no longer routes the removed /_ct/install/ path"
assert_contains "${CADDY10}" "reverse_proxy 127.0.0.1:9002 {" "Caddy invite route targets --invite-bind"
assert_contains "${CADDY10}" "flush_interval -1" "Caddy invite route disables response buffering"
INVITE_ROUTE10="$(line_of "handle /_ct/*" "${SNIPPET10}")"
DEFAULT_ROUTE10="$(line_of "reverse_proxy 127.0.0.1:30000" "${SNIPPET10}")"
if (( INVITE_ROUTE10 > 0 && INVITE_ROUTE10 < DEFAULT_ROUTE10 )); then
  pass "Caddy invite route precedes the default upstream"
else
  fail "Caddy invite route must precede the default upstream (${INVITE_ROUTE10} vs ${DEFAULT_ROUTE10})"
fi
UNIT10="$(cat "${ROOT10}/etc/systemd/system/careless-tunnel-server.service")"
assert_contains "${UNIT10}" "--status-bind 127.0.0.1:9001 --invite-bind 127.0.0.1:9002 --invite-public-url https://dnd.example.com" "proxy mode enables the admin API and invite endpoint"
assert_contains "${OUT}" "sudo careless-tunnel invite --expose \"tcp:30000\" --version ${TAG}" "summary prints the invite one-liner pinned to this release"
assert_not_contains "${OUT}" "--admin-url" "default admin URL is not repeated"
assert_contains "${OUT}" "Each invite works once and expires after 15m (--ttl)." "summary explains invite lifetime"
assert_not_contains "${LOG10}" "ufw allow 9001" "loopback admin API gets no UFW rule"
assert_not_contains "${LOG10}" "ufw allow 9002" "loopback invite endpoint gets no UFW rule"

run_install "${ROOT10}" "${RELEASE_DIR}" "${MOCK_CADDY}" --role server --https-proxy dnd.example.com:30000
expect_success "Caddy proxy re-run succeeds"
assert_eq "$(grep -cF 'import /etc/caddy/conf.d/*.caddy' "${ROOT10}/etc/caddy/Caddyfile")" "1" "managed import is not duplicated"

# The v0.3.0 binary knows no advertising flags: passing them would stop it from starting.
UNIT10="$(cat "${ROOT10}/etc/systemd/system/careless-tunnel-server.service")"
assert_not_contains "${UNIT10}" "--https-proxy" "older binary: proxied port is not passed to serve"
RUN_ENV=(FAKE_SERVE_ADVERTISES=1)
run_install "${ROOT10}" "${RELEASE_DIR}" "${MOCK_CADDY}" --role server --https-proxy dnd.example.com:30000
expect_success "Caddy proxy re-run with an advertising binary succeeds"
UNIT10="$(cat "${ROOT10}/etc/systemd/system/careless-tunnel-server.service")"
assert_contains "${UNIT10}" " --invite-public-url https://dnd.example.com --https-proxy dnd.example.com:30000" "newer binary: serve advertises the proxied port"
assert_not_contains "${UNIT10}" "--domain" "proxy mode advertises no routed domain"

ROOT10D="${WORK_DIR}/root10d"
RUN_ENV=(FAKE_SERVE_ADVERTISES=1)
run_install "${ROOT10D}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --domain dnd.example.com --domain play.example.com
expect_success "domain install with an advertising binary succeeds"
assert_contains "$(cat "${ROOT10D}/etc/systemd/system/careless-tunnel-server.service")" "--tls-bind 0.0.0.0:443 --domain dnd.example.com --domain play.example.com" "newer binary: serve advertises the routed domains"

# Two hostnames on one port: the proxy serves both, serve is told about the first only.
ROOT10E="${WORK_DIR}/root10e"
mkdir -p "${ROOT10E}/etc/caddy"
printf '%s\n' "${STOCK_CADDYFILE}" > "${ROOT10E}/etc/caddy/Caddyfile"
RUN_ENV=(FAKE_SERVE_ADVERTISES=1)
run_install "${ROOT10E}" "${RELEASE_DIR}" "${MOCK_CADDY}" --role server \
  --https-proxy dnd.example.com:30000 --https-proxy alt.example.com:30000 --https-proxy app.example.com:8080
expect_success "two proxy hostnames on one port install"
UNIT10E="$(cat "${ROOT10E}/etc/systemd/system/careless-tunnel-server.service")"
assert_contains "${UNIT10E}" " --https-proxy dnd.example.com:30000 --https-proxy app.example.com:8080" "a shared port is advertised once, under the first hostname"
assert_not_contains "${UNIT10E}" "alt.example.com" "the second hostname of a shared port is not passed to serve"
assert_contains "$(cat "${ROOT10E}/etc/caddy/conf.d/careless-tunnel.caddy")" $'alt.example.com {\n    reverse_proxy 127.0.0.1:30000' "the proxy still serves the second hostname"

ROOT10B="${WORK_DIR}/root10b"
mkdir -p "${ROOT10B}/etc/caddy"
printf '%s\n' "${STOCK_CADDYFILE}" > "${ROOT10B}/etc/caddy/Caddyfile"
RUN_ENV=(CARELESS_TEST_CADDY_VALIDATE_RC=1)
run_install "${ROOT10B}" "${RELEASE_DIR}" "${MOCK_CADDY}" --role server --https-proxy dnd.example.com:30000
expect_failure "invalid Caddy config fails loudly"
assert_eq "$(cat "${ROOT10B}/etc/caddy/Caddyfile")" "${STOCK_CADDYFILE}" "Caddyfile restored after validation failure"
assert_absent "${ROOT10B}/etc/caddy/conf.d/careless-tunnel.caddy" "Caddy snippet removed after validation failure"

# ---------------------------------------------------------------------------
printf 'Test 11: --https-proxy with Nginx + Certbot\n'
ROOT11="${WORK_DIR}/root11"
SNAP11="${WORK_DIR}/nginx-snapshots-11"
RUN_ENV=(CARELESS_TEST_NGINX_SNAPSHOTS="${SNAP11}")
run_install "${ROOT11}" "${RELEASE_DIR}" "${MOCK_NGINX}" --role server --https-proxy dnd.example.com:30000 --ufw
expect_success "Nginx proxy install succeeds"
assert_contains "$(cat "${ROOT11}/etc/nginx/conf.d/careless-tunnel.conf")" "proxy_pass http://127.0.0.1:30000;" "Nginx config proxies to the configured port"
UFW_LINE="$(line_of "ufw allow 80/tcp" "${MOCK_LOG}")"
CERTBOT_LINE="$(line_of "certbot certonly --nginx" "${MOCK_LOG}")"
if (( UFW_LINE > 0 && CERTBOT_LINE > UFW_LINE )); then
  pass "UFW rules applied before certbot"
else
  fail "UFW rules must precede certbot (ufw line ${UFW_LINE}, certbot line ${CERTBOT_LINE})"
fi
LOG11="$(cat "${MOCK_LOG}")"
assert_contains "${LOG11}" "certbot certonly --nginx --non-interactive --agree-tos --register-unsafely-without-email --cert-name dnd.example.com -d dnd.example.com" \
  "certbot only obtains the certificate (certonly, one cert per host)"
assert_not_contains "${LOG11}" "--redirect" "certbot never rewrites the managed config"
assert_eq "$(grep -c '^nginx -t$' "${MOCK_LOG}")" "2" "nginx -t validates the bootstrap and the final config"
BOOT11="$(cat "${SNAP11}/1.conf")"
assert_contains "${BOOT11}" "return 404;" "bootstrap config answers 404 for a host without a certificate"
assert_not_contains "${BOOT11}" "proxy_pass" "bootstrap config proxies nothing in plaintext"
assert_not_contains "${BOOT11}" "listen 443" "bootstrap config has no TLS server yet"
NGINX11="${ROOT11}/etc/nginx/conf.d/careless-tunnel.conf"
NGINX11_TEXT="$(cat "${NGINX11}")"
assert_eq "${NGINX11_TEXT}" "$(cat "${SNAP11}/2.conf")" "the final config is the one nginx -t validated last"
assert_contains "${NGINX11_TEXT}" $'    location / {\n        return 301 https://dnd.example.com$request_uri;\n    }' "port 80 redirects to HTTPS inside location / (ACME locations still win)"
assert_contains "${NGINX11_TEXT}" "listen 443 ssl;" "port 443 terminates TLS"
assert_contains "${NGINX11_TEXT}" "ssl_certificate /etc/letsencrypt/live/dnd.example.com/fullchain.pem;" "TLS uses the Let's Encrypt chain"
assert_contains "${NGINX11_TEXT}" "ssl_certificate_key /etc/letsencrypt/live/dnd.example.com/privkey.pem;" "TLS uses the Let's Encrypt key"
assert_contains "${NGINX11_TEXT}" "ssl_protocols TLSv1.2 TLSv1.3;" "TLS 1.2+ only"
assert_contains "${NGINX11_TEXT}" "location ^~ /_ct/ {" "Nginx routes /_ct/ (bootstrap scripts and redeem) separately"
assert_not_contains "${NGINX11_TEXT}" "/_ct/install/" "Nginx no longer routes the removed /_ct/install/ path"
assert_contains "${NGINX11_TEXT}" "proxy_pass http://127.0.0.1:9002;" "Nginx invite route targets --invite-bind"
assert_contains "${NGINX11_TEXT}" "proxy_buffering off;" "Nginx invite route disables buffering"
assert_contains "${NGINX11_TEXT}" "proxy_request_buffering off;" "Nginx invite route disables request buffering"
assert_contains "${NGINX11_TEXT}" "client_max_body_size 4k;" "Nginx invite route caps the redeem body"
assert_contains "${NGINX11_TEXT}" "proxy_cache off;" "Nginx invite route disables caching"
assert_contains "${NGINX11_TEXT}" "access_log off;" "Nginx never logs invite requests"
TLS_SERVER11="$(line_of "listen 443 ssl;" "${NGINX11}")"
INVITE_ROUTE11="$(line_of "location ^~ /_ct/" "${NGINX11}")"
UPSTREAM11="$(line_of "proxy_pass http://127.0.0.1:30000;" "${NGINX11}")"
FIRST_PROXY11="$(line_of "proxy_pass" "${NGINX11}")"
if (( TLS_SERVER11 > 0 && INVITE_ROUTE11 > TLS_SERVER11 && UPSTREAM11 > INVITE_ROUTE11 && FIRST_PROXY11 > TLS_SERVER11 )); then
  pass "everything is proxied from the TLS server only, invites before location /"
else
  fail "unexpected Nginx layout (443 at ${TLS_SERVER11}, invite ${INVITE_ROUTE11}, upstream ${UPSTREAM11}, first proxy_pass ${FIRST_PROXY11})"
fi

# A re-run with certificates in place goes straight to the final config.
SNAP11R="${WORK_DIR}/nginx-snapshots-11r"
RUN_ENV=(CARELESS_TEST_NGINX_SNAPSHOTS="${SNAP11R}")
run_install "${ROOT11}" "${RELEASE_DIR}" "${MOCK_NGINX}" --role server --https-proxy dnd.example.com:30000
expect_success "Nginx proxy re-run succeeds"
assert_not_contains "$(cat "${SNAP11R}/1.conf")" "return 404;" "a re-run keeps serving HTTPS while certbot runs"
assert_eq "$(cat "${SNAP11R}/1.conf")" "$(cat "${NGINX11}")" "a re-run applies the final config directly"
assert_contains "$(cat "${ROOT11}/etc/systemd/system/careless-tunnel-server.service")" \
  "--status-bind 127.0.0.1:9001 --invite-bind 127.0.0.1:9002 --invite-public-url https://dnd.example.com" \
  "Nginx proxy mode enables the invite endpoints"
assert_contains "${OUT}" 'sudo careless-tunnel invite --expose "tcp:30000"' "Nginx summary prints the invite one-liner"

ROOT11B="${WORK_DIR}/root11b"
run_install "${ROOT11B}" "${RELEASE_DIR}" "${MOCK_NGINX_NO_CERTBOT}" --role server --https-proxy dnd.example.com:30000
expect_failure "Nginx without certbot fails loudly"
assert_contains "${ERR}" "certbot" "missing certbot is explained"
assert_absent "${ROOT11B}/etc/nginx/conf.d/careless-tunnel.conf" "no HTTP-only Nginx config left behind"
assert_absent "${ROOT11B}/usr/local/bin/careless-tunnel" "missing certbot detected before installing"

ROOT11C="${WORK_DIR}/root11c"
RUN_ENV=(CARELESS_TEST_CERTBOT_RC=1)
run_install "${ROOT11C}" "${RELEASE_DIR}" "${MOCK_NGINX}" --role server --https-proxy dnd.example.com:30000
expect_failure "certbot failure fails loudly"
assert_contains "${ERR}" "HTTPS is NOT configured" "certbot failure never claims HTTPS success"
assert_contains "${ERR}" "certbot failed for dnd.example.com" "certbot failure names the host"
assert_not_contains "${OUT}" "installed and running" "no success banner after certbot failure"
assert_absent "${ROOT11C}/etc/nginx/conf.d/careless-tunnel.conf" "Nginx config restored after certbot failure"

PREVIOUS_NGINX="# previous working config"
mkdir -p "${ROOT11C}/etc/nginx/conf.d"
printf '%s\n' "${PREVIOUS_NGINX}" > "${ROOT11C}/etc/nginx/conf.d/careless-tunnel.conf"
RUN_ENV=(CARELESS_TEST_CERTBOT_NO_CERT=1)
run_install "${ROOT11C}" "${RELEASE_DIR}" "${MOCK_NGINX}" --role server --https-proxy dnd.example.com:30000
expect_failure "certbot success without a certificate fails loudly"
assert_contains "${ERR}" "has no certificate" "missing certificate files are detected"
assert_eq "$(cat "${ROOT11C}/etc/nginx/conf.d/careless-tunnel.conf")" "${PREVIOUS_NGINX}" "the previous Nginx config is restored"

RUN_ENV=(CARELESS_TEST_NGINX_RC=1)
run_install "${ROOT11C}" "${RELEASE_DIR}" "${MOCK_NGINX}" --role server --https-proxy dnd.example.com:30000
expect_failure "nginx -t failure fails loudly"
assert_not_contains "$(cat "${MOCK_LOG}")" "certbot" "certbot never runs against a rejected config"
assert_eq "$(cat "${ROOT11C}/etc/nginx/conf.d/careless-tunnel.conf")" "${PREVIOUS_NGINX}" "the previous Nginx config is restored after nginx -t fails"

# ---------------------------------------------------------------------------
printf 'Test 11b: Invite endpoint flags\n'
ROOT11D="${WORK_DIR}/root11d"
run_install "${ROOT11D}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server \
  --status-bind 127.0.0.1:9101 --invite-bind 127.0.0.1:9102 --invite-public-url HTTPS://Tunnel.Example.com/
expect_success "explicit invite flags without a managed proxy"
UNIT11D="$(cat "${ROOT11D}/etc/systemd/system/careless-tunnel-server.service")"
assert_contains "${UNIT11D}" "--status-bind 127.0.0.1:9101 --invite-bind 127.0.0.1:9102 --invite-public-url https://tunnel.example.com" "explicit invite flags reach the unit (URL normalized)"
assert_contains "${OUT}" "--admin-url http://127.0.0.1:9101" "non-default admin URL is printed"
assert_contains "${OUT}" "Route https://tunnel.example.com/_ct/* (bootstrap scripts and POST /_ct/redeem) to http://127.0.0.1:9102" "explains routing for an unmanaged proxy"
assert_contains "${OUT}" "(no caching, no buffering, no access log)" "unmanaged proxy guidance covers buffering"

ROOT11E="${WORK_DIR}/root11e"
run_install "${ROOT11E}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --invite-public-url https://tunnel.example.com:8443 --ufw
expect_success "--invite-public-url alone enables default invite binds"
assert_contains "$(cat "${ROOT11E}/etc/systemd/system/careless-tunnel-server.service")" \
  "--status-bind 127.0.0.1:9001 --invite-bind 127.0.0.1:9002 --invite-public-url https://tunnel.example.com:8443" \
  "default invite binds are filled in"
assert_not_contains "$(cat "${MOCK_LOG}")" "ufw allow 9002" "loopback invite bind is not opened in UFW"

ROOT11F="${WORK_DIR}/root11f"
run_install "${ROOT11F}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --status-bind 127.0.0.1:9001 \
  --invite-bind 0.0.0.0:9002 --invite-public-url https://tunnel.example.com --ufw
expect_failure "public invite bind is refused"
assert_contains "${ERR}" "--invite-bind must be a loopback address" "public invite bind refusal is explained"
assert_not_contains "$(cat "${MOCK_LOG}")" "ufw allow 9002" "the invite port is never opened in UFW"
assert_absent "${ROOT11F}/usr/local/bin/careless-tunnel" "public invite bind installed nothing"

ROOT11G="${WORK_DIR}/root11g"
mkdir -p "${ROOT11G}/etc/caddy"
printf '%s\n' "${STOCK_CADDYFILE}" > "${ROOT11G}/etc/caddy/Caddyfile"
run_install "${ROOT11G}" "${RELEASE_DIR}" "${MOCK_CADDY}" --role server --https-proxy dnd.example.com:30000 --no-invites
expect_success "--no-invites with --https-proxy"
assert_not_contains "$(cat "${ROOT11G}/etc/systemd/system/careless-tunnel-server.service")" "--invite-bind" "--no-invites leaves the invite endpoint off"
assert_not_contains "$(cat "${ROOT11G}/etc/systemd/system/careless-tunnel-server.service")" "--status-bind" "--no-invites leaves the admin API off"
assert_not_contains "$(cat "${ROOT11G}/etc/caddy/conf.d/careless-tunnel.caddy")" "/_ct/" "--no-invites adds no proxy route"
assert_not_contains "${OUT}" "careless-tunnel invite" "--no-invites prints no invite one-liner"

ROOT11H="${WORK_DIR}/root11h"
mkdir -p "${ROOT11H}/etc/caddy"
printf '%s\n' "${STOCK_CADDYFILE}" > "${ROOT11H}/etc/caddy/Caddyfile"
run_install "${ROOT11H}" "${RELEASE_DIR}" "${MOCK_CADDY}" --role server \
  --https-proxy dnd.example.com:30000 --https-proxy app.example.com:8080 --invite-public-url https://app.example.com
expect_success "invite route follows --invite-public-url"
CADDY11H="$(cat "${ROOT11H}/etc/caddy/conf.d/careless-tunnel.caddy")"
assert_eq "$(grep -c '/_ct/' "${ROOT11H}/etc/caddy/conf.d/careless-tunnel.caddy")" "1" "only one host routes /_ct/"
if [[ "${CADDY11H}" == *$'app.example.com {\n    handle /_ct/* {'* ]]; then
  pass "the invite route sits on the --invite-public-url host"
else
  fail "the invite route must sit on app.example.com:\n${CADDY11H}"
fi

reject_case "non-loopback --status-bind" --role server --status-bind 0.0.0.0:9001
reject_case "hostname --invite-bind" --role server --invite-bind localhost:9002
reject_case "plaintext --invite-public-url" --role server --invite-public-url http://tunnel.example.com
reject_case "--invite-public-url with a path" --role server --invite-public-url https://tunnel.example.com/ct
reject_case "--invite-public-url with credentials" --role server --invite-public-url 'https://user@tunnel.example.com'
reject_case "--invite-public-url IP literal" --role server --invite-public-url https://203.0.113.7
reject_case "--invite-public-url injection" --role server --invite-public-url 'https://tunnel.example.com;id'
reject_case "--no-invites with --invite-bind" --role server --no-invites --invite-bind 127.0.0.1:9002
reject_case "shared status/invite bind" --role server --status-bind 127.0.0.1:9002 --invite-bind 127.0.0.1:9002
assert_contains "${ERR}" "distinct addresses" "shared bind is explained"
reject_case "loopback check after validation" --role server --status-bind '[::]:9001'

# A proxy upstream on the admin API or invite port would publish it.
reject_case "--https-proxy onto the admin API port" --role server --https-proxy dnd.example.com:9001 --dry-run
assert_contains "${ERR}" "would publish the status listener" "admin API upstream collision is explained"
reject_case "--https-proxy onto the invite port" --role server --https-proxy dnd.example.com:9102 \
  --invite-bind 127.0.0.1:9102 --dry-run
assert_contains "${ERR}" "would publish the invite listener" "invite upstream collision is explained"
run_install "${ROOT6}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --https-proxy dnd.example.com:9001 --no-invites --dry-run
expect_success "port 9001 is a normal upstream when invites are off"

# Caddy/Nginx need *:80 and *:443, whatever address a listener binds.
reject_case "loopback --http-bind on :80 with --https-proxy" --role server --https-proxy dnd.example.com:30000 \
  --http-bind 127.0.0.1:80 --dry-run
reject_case "--status-bind on :443 with --https-proxy" --role server --https-proxy dnd.example.com:30000 \
  --status-bind 127.0.0.1:443 --dry-run
assert_contains "${ERR}" "needs ports 80/443" "proxy port conflict is explained"
reject_case "--invite-bind on :80 with --https-proxy" --role server --https-proxy dnd.example.com:30000 \
  --invite-bind 127.0.0.1:80 --dry-run

ROOT11I="${WORK_DIR}/root11i"
run_install "${ROOT11I}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server \
  --status-bind 127.0.0.1:901 --invite-bind 127.0.0.1:9002 --invite-public-url https://tunnel.example.com
expect_success "admin API on a privileged loopback port"
assert_contains "$(cat "${ROOT11I}/etc/systemd/system/careless-tunnel-server.service")" "AmbientCapabilities=CAP_NET_BIND_SERVICE" \
  "a privileged --status-bind port gets CAP_NET_BIND_SERVICE"
ROOT11J="${WORK_DIR}/root11j"
run_install "${ROOT11J}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server \
  --invite-bind 127.0.0.1:902 --invite-public-url https://tunnel.example.com
expect_success "invite endpoint on a privileged loopback port"
assert_contains "$(cat "${ROOT11J}/etc/systemd/system/careless-tunnel-server.service")" "AmbientCapabilities=CAP_NET_BIND_SERVICE" \
  "a privileged --invite-bind port gets CAP_NET_BIND_SERVICE"

# The invite one-liner installs the same repository and release as this server.
ROOT11K="${WORK_DIR}/root11k"
run_install "${ROOT11K}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --repo example-owner/example-fork \
  --invite-public-url https://tunnel.example.com
expect_success "server install from a fork with invites"
assert_contains "${OUT}" "sudo careless-tunnel invite --expose \"tcp:25565\" --repo example-owner/example-fork --version ${TAG}" \
  "invite one-liner carries --repo and --version"
assert_contains "${OUT}" "--repo example-owner/example-fork" "owner command carries --repo"

printf 'Test 11c: Whole --expose list validation\n'
reject_case "duplicate tcp: port" --role owner --server dnd.example.com:9000 --expose 'tcp:25565 tcp:25565'
assert_contains "${ERR}" "duplicate or overlapping" "duplicate spec is explained"
reject_case "duplicate port with leading zero" --role owner --server dnd.example.com:9000 --expose 'udp:25565 udp:025565'
reject_case "domain: overlapping http:" --role owner --server dnd.example.com:9000 \
  --expose 'domain:a.example.com:3000 http:a.example.com:3001'
reject_case "domain: overlapping tls:" --role owner --server dnd.example.com:9000 \
  --expose 'tls:a.example.com:3000 domain:a.example.com:3001'
reject_case "same host modulo case and trailing dot" --role owner --server dnd.example.com:9000 \
  --expose 'http:A.Example.com:3000 http:a.example.com.:3001'
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT6}" "${RELEASE_DIR}" "${MOCK_BASE}" --role owner --server dnd.example.com:9000 \
  --expose 'tcp:80 udp:80 http:a.example.com:3000 tls:a.example.com:3000 domain:b.example.com:3000' --dry-run
expect_success "distinct protocols and route kinds are not duplicates"
MANY_PORTS=""
for ((n = 1; n <= 129; n++)); do MANY_PORTS+="tcp:${n} "; done
reject_case "129 ports" --role owner --server dnd.example.com:9000 --expose "${MANY_PORTS}"
assert_contains "${ERR}" "at most 128" "port limit is explained"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT6}" "${RELEASE_DIR}" "${MOCK_BASE}" --role owner --server dnd.example.com:9000 \
  --expose "${MANY_PORTS% tcp:129 }" --dry-run
expect_success "128 ports are accepted"
MANY_DOMAINS=""
for ((n = 1; n <= 33; n++)); do MANY_DOMAINS+="domain:d${n}.example.com:3000 "; done
reject_case "33 domain: specs (66 routes)" --role owner --server dnd.example.com:9000 --expose "${MANY_DOMAINS}"
assert_contains "${ERR}" "at most 64 domain routes" "route limit is explained"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT6}" "${RELEASE_DIR}" "${MOCK_BASE}" --role owner --server dnd.example.com:9000 \
  --expose "${MANY_DOMAINS% domain:d33.example.com:3000 }" --dry-run
expect_success "32 domain: specs (64 routes) are accepted"

printf 'Test 11d: Repository names and URL values\n'
reject_case "--repo owner ." --role server --repo ./careless-tunnel
reject_case "--repo name .." --role server --repo example-owner/..
reject_case "--repo owner .." --role server --repo ../careless-tunnel
run_install "${ROOT6}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --repo example.owner/.hidden-name --dry-run
expect_success "dots inside --repo parts are still allowed"

reject_case "--invite-public-url with a password" --role server \
  --invite-public-url 'https://user:url-secret-1@tunnel.example.com'
assert_not_contains "${OUT}${ERR}" "url-secret-1" "a rejected --invite-public-url is never echoed"
reject_case "--invite-public-url with a query" --role server \
  --invite-public-url 'https://tunnel.example.com/?sig=url-secret-2'
assert_not_contains "${OUT}${ERR}" "url-secret-2" "a rejected --invite-public-url query is never echoed"
RC=0
CARELESS_INSTALL_ROOT="${ROOT6}" \
  CARELESS_RELEASE_BASE_URL="https://mirror.example.com/releases?sig=url-secret-3" \
  CARELESS_MOCK_BIN="${MOCK_BASE}" \
  bash "${INSTALLER}" --role server > "${OUT_FILE}" 2> "${ERR_FILE}" || RC=$?
OUT="$(cat "${OUT_FILE}")"
ERR="$(cat "${ERR_FILE}")"
expect_failure "a query string in CARELESS_RELEASE_BASE_URL is rejected"
assert_not_contains "${OUT}${ERR}" "url-secret-3" "a signed mirror URL is never echoed"

# ---------------------------------------------------------------------------
printf 'Test 12: GITHUB_TOKEN is only sent to GitHub, via a 0600 curl config\n'
CURL_PROBE="${WORK_DIR}/curl-probe"
mkdir -p "${CURL_PROBE}"
(
  export GITHUB_TOKEN="ghp_TestToken_123.abc"
  export CARELESS_INSTALLER_SOURCE_ONLY=1
  # shellcheck disable=SC1090
  source "${INSTALLER}"
  # shellcheck disable=SC2329
  curl() {
    local call="${CURL_PROBE}/call-$(( $(find "${CURL_PROBE}" -name 'args-*' | wc -l) + 1 ))"
    printf '%s\n' "$@" > "${call/call-/args-}"
    local prev="" arg output=""
    for arg in "$@"; do
      if [[ "${prev}" == "-K" ]]; then
        cp "${arg}" "${CURL_PROBE}/cfg-copy"
        file_mode "${arg}" > "${CURL_PROBE}/cfg-mode"
        file_mode "$(dirname "${arg}")" > "${CURL_PROBE}/cfg-dir-mode"
      fi
      if [[ "${prev}" == "--output" ]]; then
        output="${arg}"
      fi
      prev="${arg}"
    done
    : > "${output}"
  }
  download_file "https://github.com/example/repo/releases/download/v1.0.0/SHA256SUMS" "${CURL_PROBE}/gh.out"
  download_file "https://mirror.example.net/releases/download/v1.0.0/SHA256SUMS" "${CURL_PROBE}/mirror.out"
)
GH_ARGS="$(cat "${CURL_PROBE}/args-1")"
MIRROR_ARGS="$(cat "${CURL_PROBE}/args-2")"
assert_contains "${GH_ARGS}" "-K" "GitHub download passes credentials via curl -K"
assert_not_contains "${GH_ARGS}" "ghp_TestToken_123.abc" "GitHub token never appears in curl argv"
assert_contains "$(cat "${CURL_PROBE}/cfg-copy")" 'header = "Authorization: Bearer ghp_TestToken_123.abc"' "curl config carries the bearer header"
assert_eq "$(cat "${CURL_PROBE}/cfg-mode")" "600" "curl config is mode 0600"
assert_eq "$(cat "${CURL_PROBE}/cfg-dir-mode")" "700" "curl config lives in a 0700 temp dir"
assert_not_contains "${MIRROR_ARGS}" "-K" "custom mirror receives no credential config"
assert_not_contains "${MIRROR_ARGS}" "ghp_TestToken_123.abc" "custom mirror never sees the token"

RUN_ENV=(GITHUB_TOKEN='bad"token')
run_install "${WORK_DIR}/root12" "${RELEASE_DIR}" "${MOCK_BASE}" --role server
expect_success "GITHUB_TOKEN is ignored for non-GitHub mirrors"

# ---------------------------------------------------------------------------
printf 'Test 13: Multi-role uninstall/purge and proxy cleanup\n'
# Server uninstall removes installer-owned Caddy config and reloads Caddy.
run_install "${ROOT10}" "${RELEASE_DIR}" "${MOCK_CADDY}" --role server --uninstall
expect_success "server uninstall with Caddy proxy succeeds"
assert_absent "${ROOT10}/etc/caddy/conf.d/careless-tunnel.caddy" "uninstall removed Caddy snippet"
assert_not_contains "$(cat "${ROOT10}/etc/caddy/Caddyfile")" "import /etc/caddy/conf.d/*.caddy" "uninstall removed managed Caddy import"
assert_contains "$(cat "${ROOT10}/etc/caddy/Caddyfile")" "file_server" "uninstall kept the rest of the Caddyfile"
LOG13A="$(cat "${MOCK_LOG}")"
assert_contains "${LOG13A}" "systemctl disable --now careless-tunnel-server" "server stopped and disabled"
assert_contains "${LOG13A}" "systemctl reload caddy" "Caddy reloaded after cleanup"

run_install "${ROOT11}" "${RELEASE_DIR}" "${MOCK_NGINX}" --role server --uninstall
expect_success "server uninstall with Nginx proxy succeeds"
assert_absent "${ROOT11}/etc/nginx/conf.d/careless-tunnel.conf" "uninstall removed Nginx config"
assert_contains "$(cat "${MOCK_LOG}")" "systemctl reload nginx" "Nginx reloaded after cleanup"

# Server + owner on one machine: purging the server keeps shared resources.
ROOT13="${WORK_DIR}/root13"
run_install "${ROOT13}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server
expect_success "multi-role: server installed"
SERVER_TOKEN13="$(token_of "${ROOT13}/etc/careless-tunnel/tunnel.env")"
# The roles share tunnel.env: a different owner token would replace the server's.
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${OWNER_TOKEN}")
run_install "${ROOT13}" "${RELEASE_DIR}" "${MOCK_BASE}" --role owner --server dnd.example.com:9000 --expose 'tcp:25565'
expect_failure "multi-role: an owner token that differs from the server's is refused"
assert_contains "${ERR}" "holds the token of the careless-tunnel server" "shared token conflict is explained"
assert_eq "$(token_of "${ROOT13}/etc/careless-tunnel/tunnel.env")" "${SERVER_TOKEN13}" "the server token was not replaced"
assert_absent "${ROOT13}/etc/systemd/system/careless-tunnel-owner.service" "the conflicting owner was not installed"
assert_token_hidden "${OWNER_TOKEN}" "shared token conflict"
assert_token_hidden "${SERVER_TOKEN13}" "shared token conflict (server token)"
RUN_ENV=(CARELESS_TUNNEL_TOKEN="${SERVER_TOKEN13}")
run_install "${ROOT13}" "${RELEASE_DIR}" "${MOCK_BASE}" --role owner --server dnd.example.com:9000 --expose 'tcp:25565'
expect_success "multi-role: owner installed with the server's token"
run_install "${ROOT13}" "${RELEASE_DIR}" "${MOCK_BASE}" --role owner --server dnd.example.com:9000 --expose 'tcp:25565'
expect_success "multi-role: owner re-run keeps the shared token"
assert_eq "$(token_of "${ROOT13}/etc/careless-tunnel/tunnel.env")" "${SERVER_TOKEN13}" "the shared token is unchanged"
RUN_ENV=(CARELESS_TEST_USER_EXISTS=1)
run_install "${ROOT13}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --purge
expect_success "purging server while owner remains succeeds"
assert_absent "${ROOT13}/etc/systemd/system/careless-tunnel-server.service" "server unit removed"
assert_exists "${ROOT13}/etc/systemd/system/careless-tunnel-owner.service" "owner unit untouched"
assert_exists "${ROOT13}/usr/local/bin/careless-tunnel" "shared binary preserved for owner"
assert_exists "${ROOT13}/etc/careless-tunnel/tunnel.env" "shared config preserved for owner"
assert_not_contains "$(cat "${MOCK_LOG}")" "userdel" "service user preserved for owner"
assert_contains "${OUT}" "remain installed: owner" "preservation is explained"

# A monitor unit also counts as a remaining role.
cat > "${ROOT13}/etc/systemd/system/careless-tunnel-monitor.service" <<'EOF'
[Service]
ExecStart=/usr/local/bin/careless-tunnel monitor tcp:25565 --server dnd.example.com:9000 --mac 00:11:22:33:44:55
EOF
RUN_ENV=(CARELESS_TEST_USER_EXISTS=1)
run_install "${ROOT13}" "${RELEASE_DIR}" "${MOCK_BASE}" --role owner --purge
expect_success "purging owner while monitor remains succeeds"
assert_absent "${ROOT13}/etc/systemd/system/careless-tunnel-owner.service" "owner unit removed"
assert_exists "${ROOT13}/usr/local/bin/careless-tunnel" "binary preserved for monitor"
assert_exists "${ROOT13}/etc/careless-tunnel/tunnel.env" "config preserved for monitor"
assert_not_contains "$(cat "${MOCK_LOG}")" "userdel" "service user preserved for monitor"

run_install "${ROOT13}" "${RELEASE_DIR}" "${MOCK_BASE}" --role monitor --uninstall --dry-run
expect_success "monitor uninstall dry-run succeeds"
assert_exists "${ROOT13}/etc/systemd/system/careless-tunnel-monitor.service" "dry-run kept monitor unit"

RUN_ENV=(CARELESS_TEST_USER_EXISTS=1)
run_install "${ROOT13}" "${RELEASE_DIR}" "${MOCK_BASE}" --role monitor --purge
expect_success "purging the last role succeeds"
assert_absent "${ROOT13}/etc/systemd/system/careless-tunnel-monitor.service" "monitor unit removed"
assert_absent "${ROOT13}/usr/local/bin/careless-tunnel" "binary removed with the last role"
assert_absent "${ROOT13}/etc/careless-tunnel" "config purged with the last role"
assert_contains "$(cat "${MOCK_LOG}")" "systemctl disable --now careless-tunnel-monitor" "monitor stopped and disabled"
assert_contains "$(cat "${MOCK_LOG}")" "userdel careless-tunnel" "service user removed with the last role"

# Plain --uninstall keeps config; --purge then removes it.
run_install "${ROOT1}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --uninstall
expect_success "server uninstall succeeds"
assert_absent "${ROOT1}/etc/systemd/system/careless-tunnel-server.service" "uninstall removed unit"
assert_absent "${ROOT1}/usr/local/bin/careless-tunnel" "uninstall removed binary"
assert_exists "${ROOT1}/etc/careless-tunnel/tunnel.env" "uninstall preserved tunnel.env"
run_install "${ROOT1}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server --purge
expect_success "server purge succeeds"
assert_absent "${ROOT1}/etc/careless-tunnel" "purge removed /etc/careless-tunnel"

# Uninstall surfaces systemctl failures instead of hiding them.
ROOT13F="${WORK_DIR}/root13f"
run_install "${ROOT13F}" "${RELEASE_DIR}" "${MOCK_BASE}" --role server
expect_success "server installed for failure test"
FAILING_MOCK="${WORK_DIR}/mock-failing-systemctl"
make_mock_dir "${FAILING_MOCK}" useradd userdel ufw id
cat > "${FAILING_MOCK}/systemctl" <<'EOF'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >> "${CARELESS_TEST_LOG}"
[[ "${1:-}" == "disable" ]] && exit 1
exit 0
EOF
chmod 0755 "${FAILING_MOCK}/systemctl"
run_install "${ROOT13F}" "${RELEASE_DIR}" "${FAILING_MOCK}" --role server --uninstall
expect_failure "failed systemctl disable is reported"
assert_exists "${ROOT13F}/etc/systemd/system/careless-tunnel-server.service" "unit kept when it could not be stopped"

printf '\nAll %d assertions passed!\n' "${PASS_COUNT}"
