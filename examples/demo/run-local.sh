#!/usr/bin/env bash
set -euo pipefail

# Zero-Docker local runner for the 3-service inspectord demo (gateway -> billing -> catalog).
# Usage:
#   ./examples/demo/run-local.sh          # Start daemon + 3 PHP services, seed traffic, wait until Ctrl+C
#   ./examples/demo/run-local.sh --smoke  # Start, seed traffic, verify API responses, and exit 0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

PHP_BIN="${PHP:-$(command -v php8.4 2>/dev/null || command -v php)}"
EXT_PATH="${INSPECTOR_EXT:-${REPO_ROOT}/ext/modules/inspector.so}"
DAEMON_BIN="${INSPECTOR_DAEMON:-${REPO_ROOT}/build/daemon/inspectord}"
UI_DIR="${REPO_ROOT}/ui"

SMOKE=0
if [[ "${1:-}" == "--smoke" ]]; then
    SMOKE=1
fi

if [[ ! -x "$DAEMON_BIN" || ! -f "$EXT_PATH" ]]; then
    echo "Missing build artifacts ($DAEMON_BIN or $EXT_PATH). Run 'make all' first." >&2
    exit 1
fi

TMP_DIR="$(mktemp -d /tmp/inspectord-demo.XXXXXX)"
SOCK_PATH="${TMP_DIR}/inspector.sock"
DB_PATH="${TMP_DIR}/inspector.db"
DB_DIR="${TMP_DIR}/sqlite"
mkdir -p "$DB_DIR"

UI_PORT="${DEMO_UI_PORT:-9090}"
GW_PORT="${DEMO_GATEWAY_PORT:-8080}"
BILLING_PORT="${DEMO_BILLING_PORT:-8081}"
CATALOG_PORT="${DEMO_CATALOG_PORT:-8082}"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${PIDS[@]:-}"; do
        wait "$pid" 2>/dev/null || true
    done
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

"$PHP_BIN" -r '
foreach (["curl", "pdo_sqlite"] as $module) {
    if (!extension_loaded($module)) {
        fwrite(STDERR, "Demo requires PHP $module.\n");
        exit(1);
    }
}'
DEMO_DB_DIR="$DB_DIR" "$PHP_BIN" -d inspector.enabled=0 "$SCRIPT_DIR/catalog/index.php" --seed-db
DEMO_DB_DIR="$DB_DIR" "$PHP_BIN" -d inspector.enabled=0 "$SCRIPT_DIR/gateway/index.php" --seed-db

"$DAEMON_BIN" \
    --socket "$SOCK_PATH" \
    --db "$DB_PATH" \
    --http "127.0.0.1:${UI_PORT}" \
    --ui-dir "$UI_DIR" \
    >"${TMP_DIR}/inspectord.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 50); do
    if [[ -S "$SOCK_PATH" ]] && "$PHP_BIN" -r "exit(@file_get_contents('http://127.0.0.1:${UI_PORT}/api/health') ? 0 : 1);"; then
        break
    fi
    sleep 0.1
done

start_service() {
    local name="$1"
    local port="$2"
    local docroot="$3"
    DEMO_DB_DIR="$DB_DIR" \
    BILLING_URL="http://127.0.0.1:${BILLING_PORT}" \
    CATALOG_URL="http://127.0.0.1:${CATALOG_PORT}" \
    INSPECTOR_UI_URL="http://127.0.0.1:${UI_PORT}" \
    "$PHP_BIN" \
        -d "extension=${EXT_PATH}" \
        -d "inspector.enabled=1" \
        -d "inspector.mode=always_on" \
        -d "inspector.memory_enabled=1" \
        -d "inspector.socket=${SOCK_PATH}" \
        -d "inspector.distributed_tracing=1" \
        -d "inspector.service_name=${name}" \
        -d "inspector.propagate_traceparent=1" \
        -d "inspector.propagate_hosts=127.0.0.1,localhost" \
        -S "127.0.0.1:${port}" -t "$docroot" "${docroot}/index.php" \
        >"${TMP_DIR}/${name}.log" 2>&1 &
    PIDS+=($!)
}

start_service "catalog" "$CATALOG_PORT" "${SCRIPT_DIR}/catalog"
start_service "billing" "$BILLING_PORT" "${SCRIPT_DIR}/billing"
start_service "gateway" "$GW_PORT" "${SCRIPT_DIR}/gateway"

for port in "$CATALOG_PORT" "$BILLING_PORT" "$GW_PORT"; do
    for _ in $(seq 1 50); do
        if "$PHP_BIN" -r "exit(@fsockopen('127.0.0.1', ${port}, \$e, \$s, 0.2) ? 0 : 1);"; then
            break
        fi
        sleep 0.1
    done
done

echo "Seeding initial demo traffic (gateway -> billing -> catalog)..."
SEED_OUT="$("$PHP_BIN" -r "
\$gw = 'http://127.0.0.1:${GW_PORT}';
\$ui = 'http://127.0.0.1:${UI_PORT}';
\$fetch = static function (string \$path) use (\$gw): array {
    \$raw = file_get_contents(\$gw . \$path);
    if (\$raw === false) throw new RuntimeException('Demo request failed for ' . \$path);
    return json_decode(\$raw, true, 512, JSON_THROW_ON_ERROR);
};
\$checkout = \$fetch('/checkout?nplus1=1');
\$orders = \$fetch('/orders');
\$optimized = \$fetch('/orders?optimized=1');
\$slowSql = \$fetch('/slow-sql');
\$memory = \$fetch('/memory');
\$slow = \$fetch('/slow-api');
\$errors = \$fetch('/errors');
\$cache = \$fetch('/cache');
if ((\$checkout['billing']['http_code'] ?? 0) !== 200 ||
    (\$checkout['billing']['data']['catalog_status'] ?? 0) !== 200 ||
    empty(\$checkout['parallel']['stock']) || empty(\$checkout['parallel']['shipping']) ||
    (\$orders['order_count'] ?? 0) !== 15 || (\$optimized['order_count'] ?? 0) !== 15 ||
    empty(\$slowSql['checksum']) ||
    empty(\$memory['scratch_bytes_freed']) || (\$slow['first_errno'] ?? 0) !== 28 ||
    (\$slow['retry_http_code'] ?? 0) !== 200 || empty(\$errors['sql_error_triggered']) ||
    !isset(\$cache['redis_available'])) {
    throw new RuntimeException('Unexpected demo response. Check PHP extensions and service logs.');
}
usleep(300000);
\$tp = \$checkout['traceparent'] ?? '';
\$tid = (preg_match('/^00-([0-9a-f]{32})-/', \$tp, \$m)) ? \$m[1] : '';
\$dist = \$tid ? json_decode((string)file_get_contents(\$ui . '/api/distributed/' . \$tid), true) : null;
\$trends = json_decode((string)file_get_contents(\$ui . '/api/trends?window=1h'), true);
\$traces = json_decode((string)file_get_contents(\$ui . '/api/traces?limit=50'), true);
\$spanCount = is_array(\$dist['spans'] ?? null) ? count(\$dist['spans']) : 0;
\$traceCount = is_array(\$traces['traces'] ?? null) ? count(\$traces['traces']) : 0;
echo json_encode(['trace_id' => \$tid, 'distributed_spans' => \$spanCount, 'total_traces' => \$traceCount, 'endpoints' => count(\$trends['endpoints'] ?? [])]);
if (\$spanCount < 5 || \$traceCount < 10) exit(1);
")"
echo "Demo seeded: ${SEED_OUT}"

if [[ "$SMOKE" -eq 1 ]]; then
    echo "Demo smoke test PASSED."
    exit 0
fi

echo ""
echo "inspectord Demo is running!"
echo "  Demo App UI : http://127.0.0.1:${GW_PORT}"
echo "  DevTools UI : http://127.0.0.1:${UI_PORT}"
echo "Press Ctrl+C to stop."
wait
