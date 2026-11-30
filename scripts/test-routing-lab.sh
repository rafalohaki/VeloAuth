#!/usr/bin/env bash
# Routing lab for VeloAuth 1.6.4 (PR #94): forced hosts, try-list priority, strict
# forced hosts, global fallback, embedded auth recovery and warning rate limiting.
#
# Everything is loopback-only. The bots connect to 127.0.0.1 and send the scenario
# virtual host only in the Minecraft handshake, so no DNS or /etc/hosts entry is used.
#
# Usage:
#   ./scripts/test-routing-lab.sh
#   VELOAUTH_PLUGIN_JAR=/absolute/path/to/veloauth.jar ./scripts/test-routing-lab.sh
#
# Requirements: Java 25+, Node.js 22+, npm, curl, unzip, python3. The first run
# downloads the checksum-pinned Velocity 4.3.1 build 45 and NanoLimbo 1.13.0 into
# e2e/.cache. The first run also installs the pinned Mineflayer dependency.
#
# The plugin JAR is built with ./mvnw when VELOAUTH_PLUGIN_JAR is not supplied.
# Logs and the temporary run directory are kept on exit for evidence.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
E2E_DIR="${PROJECT_DIR}/e2e"
CACHE_DIR="${E2E_DIR}/.cache"
BOT_SCRIPT="${E2E_DIR}/routing-bot.mjs"
RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/veloauth-routing-lab.XXXXXX")"

# Keep these pins aligned with scripts/test-velocity-external.sh.
VELOCITY_URL="https://fill-data.papermc.io/v1/objects/0844bcabdcdb4f5b875906fd4c3365bc1bb76918e42bc595ed88ad195258dd75/velocity-4.3.1-45.jar"
VELOCITY_SHA256="0844bcabdcdb4f5b875906fd4c3365bc1bb76918e42bc595ed88ad195258dd75"
NANOLIMBO_URL="https://github.com/Nan1t/NanoLimbo/releases/download/v1.13.0/NanoLimbo.jar"
NANOLIMBO_SHA256="884dc3d4941fb0964dfd348cebc66afb692b156a213cc980d6f47f02441432cf"
VELOCITY_JAR="${CACHE_DIR}/velocity-4.3.1-45.jar"
NANOLIMBO_JAR="${CACHE_DIR}/NanoLimbo-1.13.0.jar"

VELOCITY_PID=""
AUTH_PID=""
A_PID=""
B_PID=""
BOT_PID=""
PIDS=()

cleanup_process() {
  local pid="$1"
  [[ -n "${pid}" ]] || return 0
  if kill -0 "${pid}" 2>/dev/null; then
    kill -TERM "${pid}" 2>/dev/null || true
    for _ in {1..50}; do
      if ! kill -0 "${pid}" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "${pid}" 2>/dev/null; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
  fi
  wait "${pid}" 2>/dev/null || true
}

cleanup() {
  cleanup_process "${BOT_PID}"
  cleanup_process "${A_PID}"
  cleanup_process "${B_PID}"
  cleanup_process "${AUTH_PID}"
  cleanup_process "${VELOCITY_PID}"
  for pid in "${PIDS[@]:-}"; do
    cleanup_process "${pid}"
  done
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  if [[ -n "${PROXY_LOG:-}" && -f "${PROXY_LOG}" ]]; then
    echo "--- ${PROXY_LOG} (tail) ---" >&2
    tail -80 "${PROXY_LOG}" >&2 || true
  fi
  exit 1
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "sha256sum or shasum is required" >&2
    exit 1
  fi
}

fetch_pinned() {
  local url="$1" sha="$2" out="$3"
  if [[ -f "${out}" ]] && [[ "$(sha256_file "${out}")" == "${sha}" ]]; then
    return 0
  fi
  mkdir -p "${CACHE_DIR}"
  echo "Routing lab: downloading $(basename "${out}")"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --fail --silent --show-error --location --max-time 120 \
    --max-filesize 150000000 \
    --output "${out}.part" "${url}" || fail "download failed: ${url}"
  local actual
  actual="$(sha256_file "${out}.part")"
  if [[ "${actual}" != "${sha}" ]]; then
    rm -f -- "${out}.part"
    fail "checksum mismatch for $(basename "${out}"): expected ${sha}, got ${actual}"
  fi
  mv -- "${out}.part" "${out}"
}

reserve_ports() {
  local count="$1"
  python3 - "${count}" <<'PY'
import socket
import sys

count = int(sys.argv[1])
sockets = []
try:
    for _ in range(count):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        sockets.append(sock)
    print(*[sock.getsockname()[1] for sock in sockets])
finally:
    for sock in sockets:
        sock.close()
PY
}

wait_for_port() {
  local port="$1" pid="$2" label="$3"
  for _ in $(seq 1 240); do
    if python3 - "${port}" <<'PY' >/dev/null 2>&1
import socket
import sys

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(0.5)
try:
    sys.exit(0 if sock.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
finally:
    sock.close()
PY
    then
      return 0
    fi
    if [[ -n "${pid}" ]] && ! kill -0 "${pid}" 2>/dev/null; then
      break
    fi
    sleep 0.25
  done
  fail "${label} did not listen on 127.0.0.1:${port}"
}

wait_for_log() {
  local file="$1" needle="$2" pid="$3" label="$4"
  for _ in $(seq 1 240); do
    if grep -Fq -- "${needle}" "${file}" 2>/dev/null; then
      return 0
    fi
    if [[ -n "${pid}" ]] && ! kill -0 "${pid}" 2>/dev/null; then
      break
    fi
    sleep 0.25
  done
  echo "--- ${file} (tail) ---" >&2
  tail -80 "${file}" >&2 || true
  fail "${label} did not log: ${needle}"
}

wait_for_file_text() {
  local file="$1" needle="$2" pid="$3" label="$4"
  for _ in $(seq 1 240); do
    if grep -Fq -- "${needle}" "${file}" 2>/dev/null; then
      return 0
    fi
    if [[ -n "${pid}" ]] && ! kill -0 "${pid}" 2>/dev/null; then
      break
    fi
    sleep 0.25
  done
  echo "--- ${file} (tail) ---" >&2
  tail -80 "${file}" >&2 || true
  fail "${label} did not print: ${needle}"
}

count_warn_lines() {
  local file="$1" phrase="$2" offset="${3:-0}"
  tail -n +"$((offset + 1))" "${file}" 2>/dev/null \
    | grep -F -- "${phrase}" \
    | grep -c 'WARN' || true
}

write_nanolimbo_config() {
  local destination="$1" port="$2" marker="$3"
  mkdir -p "${destination}"
  unzip -p "${NANOLIMBO_JAR}" settings.yml | awk \
    -v port="${port}" -v marker="${marker}" '
      $0 == "  ip: \"localhost\"" {
        print "  ip: \"127.0.0.1\""
        next
      }
      $0 == "  port: 65535" {
        print "  port: " port
        next
      }
      $0 == "  text: \"<white>Welcome to the <gradient:blue:white>NanoLimbo<white>!\"" {
        print "  text: \"<white>" marker "\""
        next
      }
      $0 == "  transportType: EPOLL" {
        print "  transportType: NIO"
        next
      }
      $0 == "logPlayersIp: true" {
        print "logPlayersIp: false"
        next
      }
      { print }
    ' >"${destination}/settings.yml"
}

start_limbo() {
  local name="$1" directory="$2" port="$3" marker="$4"
  write_nanolimbo_config "${directory}" "${port}" "${marker}"
  (
    cd "${directory}"
    exec java -Xms32m -Xmx128m -jar "${NANOLIMBO_JAR}" >>"${directory}/limbo.log" 2>&1
  ) &
  LIMBO_PID=$!
  PIDS+=("${LIMBO_PID}")
  wait_for_port "${port}" "${LIMBO_PID}" "NanoLimbo ${name}"
  wait_for_log "${directory}/limbo.log" "Server started on" "${LIMBO_PID}" "NanoLimbo ${name}"
}

stop_limbo() {
  local pid="$1"
  cleanup_process "${pid}"
}

write_velocity_config() {
  local directory="$1" proxy_port="$2" try_list="$3" forced_hosts="$4" mode="$5"
  {
    echo 'config-version = "2.9"'
    echo "bind = \"127.0.0.1:${proxy_port}\""
    echo 'online-mode = false'
    echo 'player-info-forwarding-mode = "none"'
    echo 'force-key-authentication = false'
    echo 'forwarding-secret-file = "forwarding.secret"'
    echo 'show-max-players = 20'
    echo '[servers]'
    if [[ "${mode}" == "external" ]]; then
      echo "limbo = \"127.0.0.1:${AUTH_PORT}\""
    fi
    echo "a = \"127.0.0.1:${A_PORT}\""
    echo "b = \"127.0.0.1:${B_PORT}\""
    echo "try = ${try_list}"
    echo '[forced-hosts]'
    if [[ -n "${forced_hosts}" ]]; then
      printf '%s\n' "${forced_hosts}"
    fi
    echo '[advanced]'
    echo 'login-ratelimit = 0'
  } >"${directory}/velocity.toml"
}

write_plugin_config() {
  local directory="$1" mode="$2" strict="$3" global="$4" include_routing="$5"
  mkdir -p "${directory}/plugins/veloauth"
  {
    echo 'language: en'
    echo 'database:'
    echo '  storage-type: H2'
    echo 'premium:'
    echo '  check-enabled: false'
    echo 'report:'
    echo '  enabled: false'
    echo 'auth-server:'
    echo "  mode: ${mode}"
    if [[ "${mode}" == "external" ]]; then
      echo '  server-name: limbo'
    fi
    echo '  timeout-seconds: 120'
    echo 'connection:'
    echo '  auto-transfer-delay-ms: 1500'
    if [[ "${include_routing}" == true ]]; then
      echo "  strict-forced-hosts: ${strict}"
      echo "  global-fallback: ${global}"
    fi
  } >"${directory}/plugins/veloauth/config.yml"
}

start_group_proxy() {
  local group="$1" try_list="$2" forced_hosts="$3" mode="$4" strict="$5" global="$6" include_routing="$7"
  GROUP_DIR="${RUN_DIR}/group-${group}"
  PROXY_LOG="${GROUP_DIR}/velocity.log"
  mkdir -p "${GROUP_DIR}/plugins/veloauth" "${GROUP_DIR}/plugins/bStats"
  cp "${PLUGIN_JAR}" "${GROUP_DIR}/plugins/veloauth.jar"
  printf 'enabled: false\n' >"${GROUP_DIR}/plugins/bStats/config.txt"
  printf '%s\n' 'routing-lab-loopback-only-secret' >"${GROUP_DIR}/forwarding.secret"
  write_velocity_config "${GROUP_DIR}" "${PROXY_PORT}" "${try_list}" "${forced_hosts}" "${mode}"
  write_plugin_config "${GROUP_DIR}" "${mode}" "${strict}" "${global}" "${include_routing}"
  (
    cd "${GROUP_DIR}"
    exec java -Xms128m -Xmx512m -jar "${VELOCITY_JAR}" >>"${PROXY_LOG}" 2>&1
  ) &
  VELOCITY_PID=$!
  PIDS+=("${VELOCITY_PID}")
  wait_for_log "${PROXY_LOG}" "Ready - player connections allowed" "${VELOCITY_PID}" "Velocity (${group})"
  wait_for_port "${PROXY_PORT}" "${VELOCITY_PID}" "Velocity (${group})"
}

stop_group_proxy() {
  cleanup_process "${VELOCITY_PID}"
  VELOCITY_PID=""
}

run_bot() {
  local name="$1" username="$2" fake_host="$3" expect="$4"
  shift 4
  local log="${RUN_DIR}/bot-${name}.log"
  local rc=0
  node "${BOT_SCRIPT}" 127.0.0.1 "${PROXY_PORT}" "${username}" "${fake_host}" "${expect}" "$@" \
    >"${log}" 2>&1 || rc=$?
  if [[ "${rc}" -ne 0 ]]; then
    echo "FAIL [${name}] bot exited ${rc}" >&2
    cat "${log}" >&2
    fail "${name} did not meet its routing expectation"
  fi
  grep -Fq 'ROUTING PASS' "${log}" || fail "${name} exited 0 without ROUTING PASS"
  local summary
  summary="$(grep -F 'ROUTING PASS' "${log}" | tail -1)"
  echo "PASS [${name}] ${summary} (log ${log})"
}

start_bot_background() {
  local name="$1" username="$2" fake_host="$3" expect="$4"
  shift 4
  local log="${RUN_DIR}/bot-${name}.log"
  node "${BOT_SCRIPT}" 127.0.0.1 "${PROXY_PORT}" "${username}" "${fake_host}" "${expect}" "$@" \
    >"${log}" 2>&1 &
  BOT_PID=$!
  BOT_LOG="${log}"
}

wait_for_bot() {
  local name="$1" timeout_seconds="$2"
  local deadline=$((SECONDS + timeout_seconds))
  while kill -0 "${BOT_PID}" 2>/dev/null; do
    if (( SECONDS >= deadline )); then
      kill "${BOT_PID}" 2>/dev/null || true
      echo "FAIL [${name}] bot timed out after ${timeout_seconds}s" >&2
      cat "${BOT_LOG}" >&2 || true
      fail "${name} did not finish"
    fi
    sleep 0.25
  done
  local rc=0
  wait "${BOT_PID}" 2>/dev/null || rc=$?
  BOT_PID=""
  if [[ "${rc}" -ne 0 ]]; then
    echo "FAIL [${name}] bot exited ${rc}" >&2
    cat "${BOT_LOG}" >&2 || true
    fail "${name} did not meet its routing expectation"
  fi
  grep -Fq 'ROUTING PASS' "${BOT_LOG}" || fail "${name} exited 0 without ROUTING PASS"
  local summary
  summary="$(grep -F 'ROUTING PASS' "${BOT_LOG}" | tail -1)"
  echo "PASS [${name}] ${summary} (log ${BOT_LOG})"
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "$1 is required for the routing lab"
}

for command in java node npm python3 curl unzip; do
  require_command "${command}"
done
[[ -f "${BOT_SCRIPT}" ]] || fail "missing bot script: ${BOT_SCRIPT}"

if [[ -n "${VELOAUTH_PLUGIN_JAR:-}" ]]; then
  PLUGIN_JAR="${VELOAUTH_PLUGIN_JAR}"
  if [[ "${PLUGIN_JAR}" != /* || ! -f "${PLUGIN_JAR}" || -L "${PLUGIN_JAR}" ]]; then
    fail "VELOAUTH_PLUGIN_JAR must be an absolute regular non-symlink file"
  fi
  echo "Routing lab: using plugin JAR ${PLUGIN_JAR}"
else
  echo "Routing lab: building plugin JAR"
  (cd "${PROJECT_DIR}" && ./mvnw -B -q clean package -DskipTests) \
    || fail "Maven package failed"
  PLUGIN_JAR="$(find "${PROJECT_DIR}/target" -maxdepth 1 -type f -name 'veloauth-*.jar' ! -name 'original-*' -print | head -1)"
  [[ -n "${PLUGIN_JAR}" && -f "${PLUGIN_JAR}" ]] || fail "no VeloAuth JAR found under target/"
  echo "Routing lab: built ${PLUGIN_JAR}"
fi

fetch_pinned "${VELOCITY_URL}" "${VELOCITY_SHA256}" "${VELOCITY_JAR}"
fetch_pinned "${NANOLIMBO_URL}" "${NANOLIMBO_SHA256}" "${NANOLIMBO_JAR}"

if [[ ! -d "${E2E_DIR}/node_modules/mineflayer" ]]; then
  echo "Routing lab: installing Mineflayer"
  (cd "${E2E_DIR}" && npm install --no-audit --no-fund --loglevel=error) \
    || fail "npm install failed in e2e/"
fi
node --check "${BOT_SCRIPT}" || fail "bot syntax check failed"

read -r AUTH_PORT A_PORT B_PORT < <(reserve_ports 3)
echo "Routing lab: auth=${AUTH_PORT} a=${A_PORT} b=${B_PORT} run=${RUN_DIR}"

start_limbo auth "${RUN_DIR}/auth" "${AUTH_PORT}" LAB_AUTH
AUTH_PID="${LIMBO_PID}"
start_limbo a "${RUN_DIR}/backend-a" "${A_PORT}" LAB_A
A_PID="${LIMBO_PID}"
start_limbo b "${RUN_DIR}/backend-b" "${B_PORT}" LAB_B
B_PID="${LIMBO_PID}"

start_a() {
  start_limbo a "${RUN_DIR}/backend-a" "${A_PORT}" LAB_A
  A_PID="${LIMBO_PID}"
}

stop_a() {
  stop_limbo "${A_PID}"
  A_PID=""
}

start_b() {
  start_limbo b "${RUN_DIR}/backend-b" "${B_PORT}" LAB_B
  B_PID="${LIMBO_PID}"
}

stop_b() {
  stop_limbo "${B_PID}"
  B_PID=""
}

start_proxy_for() {
  local group="$1" try_list="$2" forced_hosts="$3" mode="$4" strict="$5" global="$6" include_routing="$7"
  PROXY_PORT="$(reserve_ports 1)"
  start_group_proxy "${group}" "${try_list}" "${forced_hosts}" "${mode}" "${strict}" "${global}" "${include_routing}"
  echo "Routing lab: group ${group} proxy log ${PROXY_LOG}"
}

# Group 1: 1.6.3-shaped config (routing keys omitted entirely) with try ["b"].
# A online via forced host, A offline -> B through try, no forced host -> B.
start_proxy_for default '["b"]' $'"a.veloauth.test" = ["a"]' external '' '' false
DEFAULT_CONFIG="${GROUP_DIR}/plugins/veloauth/config.yml"
if grep -Eq 'strict-forced-hosts|global-fallback' "${DEFAULT_CONFIG}"; then
  fail "default group must omit connection.strict-forced-hosts/global-fallback"
fi
run_bot default-a LabD1 a.veloauth.test A
stop_a
run_bot default-fallback LabD2 a.veloauth.test B
# Uppercase virtual host is not a configured [forced-hosts] key, so it must fall
# through to the try list exactly like any other unmatched host.
run_bot default-no-forced-host LabD3 UPPER.VELOAUTH.TEST B
stop_group_proxy

# Group 2: strict forced host, A offline. The warning limiter is 30 s; a 20 s wait
# must produce exactly one "No reachable server in forced host" WARN. Then recover
# when A returns, and finally assert the normal online path.
start_proxy_for strict '["b"]' $'"a.veloauth.test" = ["a"]' external true true true
STRICT_LOG_OFFSET="$(wc -l <"${PROXY_LOG}" | tr -d ' ')"
run_bot strict-wait LabS1 a.veloauth.test AUTH --wait-seconds 20
STRICT_WARNINGS="$(count_warn_lines "${PROXY_LOG}" 'No reachable server in forced host' "${STRICT_LOG_OFFSET}")"
[[ "${STRICT_WARNINGS}" == "1" ]] \
  || fail "strict forced-host warning count was ${STRICT_WARNINGS}, expected exactly 1 in the 20s window"
grep -Fq 'connection.strict-forced-hosts is true, so no other backend is selected' "${PROXY_LOG}" \
  || fail "strict group did not log the disabled non-forced-host selection"
echo "PASS [strict-rate-limit] exactly 1 'No reachable server in forced host' WARN in 20s; strict-selection message present"

start_bot_background strict-recovery LabS2 a.veloauth.test A --recovery
wait_for_file_text "${BOT_LOG}" 'AUTH_REACHED' "${BOT_PID}" 'strict recovery bot'
wait_for_log "${PROXY_LOG}" 'No available backend servers for LabS2 - starting background retry' "${VELOCITY_PID}" 'strict recovery wait loop'
sleep 1
start_a
wait_for_bot strict-recovery 60
grep -Fq 'after waiting - transferring to a' "${PROXY_LOG}" \
  || fail "strict recovery did not log 'after waiting - transferring to a'"
echo "PASS [strict-recovery] log contains 'after waiting - transferring to a'"
run_bot strict-online LabS3 a.veloauth.test A
stop_group_proxy

# Group 3: strict forced host a = ["a", "b"], try = []. Both online -> A by order;
# A offline with B online -> B, proving the strict list is walked instead of fallback.
start_proxy_for strict-multi '[]' $'"a.veloauth.test" = ["a", "b"]' external true true true
run_bot strict-multi-order LabSM1 a.veloauth.test A
stop_a
run_bot strict-multi-second LabSM2 a.veloauth.test B
stop_group_proxy

# Group 4: strict=false, global-fallback=false, try = []. A offline stays on auth
# (warning logged); A online is reached through the saved forced-host target.
start_proxy_for no-fallback '[]' $'"a.veloauth.test" = ["a"]' external false false true
stop_a
run_bot no-fallback-wait LabN1 a.veloauth.test AUTH --wait-seconds 12
grep -Fq 'connection.global-fallback is false, so no other backend is selected' "${PROXY_LOG}" \
  || fail "no-fallback group did not log the disabled global fallback"
echo "PASS [no-fallback] log contains 'connection.global-fallback is false, so no other backend is selected'"
start_a
run_bot no-fallback-online LabN2 a.veloauth.test A
stop_group_proxy

# Group 5: embedded auth, strict forced host, A offline. The bot waits on the
# embedded limbo and reaches A once it starts; B must never be selected.
start_proxy_for embedded '["b"]' $'"a.veloauth.test" = ["a"]' embedded true true true
stop_a
start_bot_background embedded-recovery LabE1 a.veloauth.test A --recovery
wait_for_file_text "${BOT_LOG}" 'AUTH_REACHED' "${BOT_PID}" 'embedded recovery bot'
wait_for_log "${PROXY_LOG}" 'No available backend servers for LabE1 - starting background retry' "${VELOCITY_PID}" 'embedded recovery wait loop'
sleep 1
start_a
wait_for_bot embedded-recovery 60
grep -Fq 'after waiting - transferring to a' "${PROXY_LOG}" \
  || fail "embedded recovery did not log 'after waiting - transferring to a'"
echo "PASS [embedded-recovery] log contains 'after waiting - transferring to a'"
stop_group_proxy

# Group 6: legacy defaults (routing keys omitted), try ["b"], forced host A, both A
# and B offline. The first forced-target resolution logs unthrottled; the first
# async wait-loop recheck logs once through the 30 s limiter -> exactly 2 WARNs in
# 20 s, and no WARN with the suppressed debug text. B then recovers the player.
stop_b
stop_a
start_proxy_for default-wait '["b"]' $'"a.veloauth.test" = ["a"]' external '' '' false
DEFAULT_WAIT_LOG_OFFSET="$(wc -l <"${PROXY_LOG}" | tr -d ' ')"
start_bot_background default-wait LabW1 a.veloauth.test B --recovery
wait_for_file_text "${BOT_LOG}" 'AUTH_REACHED' "${BOT_PID}" 'default-wait bot'
WAIT_STARTED_AT=${SECONDS}
WAIT_WARNINGS=0
while (( SECONDS - WAIT_STARTED_AT < 25 )); do
  WAIT_WARNINGS="$(count_warn_lines "${PROXY_LOG}" 'is offline - falling back to try list' "${DEFAULT_WAIT_LOG_OFFSET}")"
  if [[ "${WAIT_WARNINGS}" == "2" ]]; then
    break
  fi
  if ! kill -0 "${BOT_PID}" 2>/dev/null; then
    cat "${BOT_LOG}" >&2 || true
    fail "default-wait bot exited while waiting for two forced-target WARNs"
  fi
  sleep 0.5
done
while (( SECONDS - WAIT_STARTED_AT < 20 )); do
  sleep 0.5
done
WAIT_WARNINGS="$(count_warn_lines "${PROXY_LOG}" 'is offline - falling back to try list' "${DEFAULT_WAIT_LOG_OFFSET}")"
[[ "${WAIT_WARNINGS}" == "2" ]] \
  || fail "default-wait forced-target WARN count after 20s was ${WAIT_WARNINGS}, expected exactly 2"
SUPPRESSED_WARNINGS="$(count_warn_lines "${PROXY_LOG}" 'warning suppressed' "${DEFAULT_WAIT_LOG_OFFSET}")"
[[ "${SUPPRESSED_WARNINGS}" == "0" ]] \
  || fail "suppressed warning text leaked into WARN lines (${SUPPRESSED_WARNINGS})"
echo "PASS [default-wait-warnings] exactly 2 forced-target offline WARNs in 20s, suppressed text never at WARN"
start_b
wait_for_bot default-wait 60
grep -Fq 'after waiting - transferring to b' "${PROXY_LOG}" \
  || fail "default-wait recovery did not log 'after waiting - transferring to b'"
echo "PASS [default-wait-recovery] log contains 'after waiting - transferring to b'"
stop_group_proxy

echo
echo "ROUTING LAB PASSED: all forced-host, fallback, strict, embedded and rate-limit scenarios"
echo "Evidence directory: ${RUN_DIR}"
for log in "${RUN_DIR}"/group-*/velocity.log; do
  echo "proxy log: ${log}"
done
