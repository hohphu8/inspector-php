<?php

declare(strict_types=1);

// Demo Service 1: gateway (entry point for all inspectord showcase scenarios).

$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$billingUrl = rtrim(getenv('BILLING_URL') ?: 'http://127.0.0.1:8081', '/');
$catalogUrl = rtrim(getenv('CATALOG_URL') ?: 'http://127.0.0.1:8082', '/');
$uiUrl = rtrim(getenv('INSPECTOR_UI_URL') ?: 'http://127.0.0.1:9090', '/');
$redisHost = getenv('DEMO_REDIS_HOST') ?: '127.0.0.1';
$redisPort = (int) (getenv('DEMO_REDIS_PORT') ?: '6379');
$dbPath = getenv('DEMO_DB_DIR') ? rtrim((string) getenv('DEMO_DB_DIR'), '/') . '/gateway.sqlite' : ':memory:';

function gatewayDb(string $path): PDO {
    $pdo = new PDO($path === ':memory:' ? 'sqlite::memory:' : 'sqlite:' . $path);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec('CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, customer TEXT, total_cents INTEGER)');
    $pdo->exec('CREATE TABLE IF NOT EXISTS order_items (id INTEGER PRIMARY KEY, order_id INTEGER, sku TEXT, qty INTEGER)');
    $count = (int) $pdo->query('SELECT COUNT(*) FROM orders')->fetchColumn();
    if ($count === 0) {
        $insO = $pdo->prepare('INSERT INTO orders (id, customer, total_cents) VALUES (?, ?, ?)');
        $insI = $pdo->prepare('INSERT INTO order_items (id, order_id, sku, qty) VALUES (?, ?, ?, ?)');
        $itemId = 1;
        for ($o = 1; $o <= 15; $o++) {
            $insO->execute([$o, "customer-{$o}@example.test", 2500 * $o]);
            for ($k = 1; $k <= 3; $k++) {
                $insI->execute([$itemId++, $o, sprintf('SKU-%03d', ($o + $k) % 12 + 1), $k]);
            }
        }
    }
    return $pdo;
}

function fetchOrdersNPlusOne(PDO $pdo): array {
    $orders = $pdo->query('SELECT id, customer, total_cents FROM orders ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
    $stmt = $pdo->prepare('SELECT id, sku, qty FROM order_items WHERE order_id = ?');
    foreach ($orders as &$order) {
        $stmt->execute([$order['id']]);
        $order['items'] = $stmt->fetchAll(PDO::FETCH_ASSOC);
        usleep(700);
    }
    unset($order);
    return $orders;
}

function fetchOrdersOptimized(PDO $pdo): array {
    $orders = $pdo->query('SELECT id, customer, total_cents FROM orders ORDER BY id')->fetchAll(PDO::FETCH_ASSOC);
    $ids = array_column($orders, 'id');
    $placeholders = implode(',', array_fill(0, count($ids), '?'));
    $stmt = $pdo->prepare("SELECT id, order_id, sku, qty FROM order_items WHERE order_id IN ({$placeholders})");
    $stmt->execute($ids);
    $byOrder = [];
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $byOrder[(int) $row['order_id']][] = $row;
    }
    foreach ($orders as &$order) {
        $order['items'] = $byOrder[(int) $order['id']] ?? [];
    }
    unset($order);
    return $orders;
}

function runParallelCatalogChecks(string $catalogUrl): array {
    $mh = curl_multi_init();
    $chStock = curl_init($catalogUrl . '/stock');
    curl_setopt($chStock, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($chStock, CURLOPT_TIMEOUT, 3);
    $chShip = curl_init($catalogUrl . '/shipping');
    curl_setopt($chShip, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($chShip, CURLOPT_TIMEOUT, 3);

    curl_multi_add_handle($mh, $chStock);
    curl_multi_add_handle($mh, $chShip);

    do {
        $status = curl_multi_exec($mh, $active);
        if ($active) {
            curl_multi_select($mh, 0.2);
        }
    } while ($active && $status === CURLM_OK);
    while (curl_multi_info_read($mh)) {
    }

    $stock = json_decode((string) curl_multi_getcontent($chStock), true);
    $ship = json_decode((string) curl_multi_getcontent($chShip), true);
    curl_multi_remove_handle($mh, $chStock);
    curl_multi_remove_handle($mh, $chShip);
    curl_multi_close($mh);
    return ['stock' => $stock, 'shipping' => $ship];
}

function callBillingCharge(string $billingUrl, bool $nPlusOne): array {
    $ch = curl_init($billingUrl . '/charge' . ($nPlusOne ? '?nplus1=1' : ''));
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_TIMEOUT, 3);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    return ['http_code' => $code, 'data' => is_string($raw) ? json_decode($raw, true) : null];
}

function buildRetainedReportPayload(): array {
    $rows = [];
    for ($i = 0; $i < 240; $i++) {
        $rows[] = str_repeat('R', 16384) . "#{$i}";
    }
    return $rows;
}

function buildScratchBuffer(): array {
    $scratch = [];
    for ($i = 0; $i < 120; $i++) {
        $scratch[] = str_repeat('S', 16384) . "#{$i}";
    }
    return $scratch;
}

function releaseScratchBuffer(array &$scratch): int {
    $bytes = count($scratch) * 16384;
    $scratch = [];
    return $bytes;
}

if (PHP_SAPI === 'cli' && ($argv[1] ?? '') === '--seed-db') {
    gatewayDb($dbPath);
    exit;
}

if ($uri === '/' || $uri === '') {
    header('Content-Type: text/html; charset=utf-8');
    $safeUi = htmlspecialchars($uiUrl, ENT_QUOTES, 'UTF-8');
    echo <<<HTML
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>inspectord 3-Service Demo</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 820px; margin: 40px auto; padding: 0 20px; background: #0f1117; color: #e6edf3; }
    h1 { margin-bottom: 6px; }
    p.sub { color: #8b949e; margin-top: 0; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; margin: 24px 0; }
    .card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }
    .card h3 { margin: 0 0 6px; font-size: 15px; }
    .card p { margin: 0 0 12px; font-size: 13px; color: #8b949e; }
    a.btn { display: inline-block; padding: 6px 12px; border-radius: 6px; background: #238636; color: #fff; text-decoration: none; font-size: 13px; font-weight: 600; }
    a.btn.alt { background: #1f6feb; }
    pre { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 12px; }
  </style>
</head>
<body>
  <h1>inspectord 3-Service Demo</h1>
  <p class="sub">gateway -> billing -> catalog with W3C traceparent, SQL N+1, async cURL, memory deltas, Redis, and errors.</p>
  <p>
    <a class="btn alt" href="{$safeUi}" target="_blank" rel="noopener">Open inspectord DevTools UI ({$safeUi})</a>
    <a class="btn" href="#" id="run-all-btn" style="margin-left:8px;">Run All Scenarios</a>
    <span id="run-all-status" style="margin-left:10px;font-size:13px;color:#8b949e;"></span>
  </p>
  <div class="grid">
    <div class="card"><h3>Distributed Checkout</h3><p>gateway -> billing -> catalog + parallel curl_multi checks.</p><a class="btn" href="/checkout?nplus1=1">GET /checkout?nplus1=1</a></div>
    <div class="card"><h3>SQL N+1 (Before)</h3><p>15 queries in a loop -> flags db.n_plus_one in Insights.</p><a class="btn" href="/orders">GET /orders</a></div>
    <div class="card"><h3>SQL Batch (After)</h3><p>Batched IN(...) query -> use Compare against /orders.</p><a class="btn alt" href="/orders?optimized=1">GET /orders?optimized=1</a></div>
    <div class="card"><h3>Slow SQL Query</h3><p>Heavy recursive CTE scan -> flags db.slow_query in Insights.</p><a class="btn" href="/slow-sql">GET /slow-sql</a></div>
    <div class="card"><h3>Memory Growth &amp; Release</h3><p>Retained payload vs freed scratch -> Memory Flame Graph.</p><a class="btn" href="/memory">GET /memory</a></div>
    <div class="card"><h3>HTTP Timeout &amp; Retry</h3><p>100ms timeout to billing/slow -> Network &amp; Insights alerts.</p><a class="btn" href="/slow-api">GET /slow-api</a></div>
    <div class="card"><h3>Exceptions &amp; Errors</h3><p>Chained exception, @-suppressed warning, and SQL error.</p><a class="btn" href="/errors">GET /errors</a></div>
    <div class="card"><h3>Redis Cache</h3><p>Cache misses, hits, pipeline, and repeated key warnings.</p><a class="btn" href="/cache">GET /cache</a></div>
  </div>
  <script>
    document.getElementById('run-all-btn').addEventListener('click', async (ev) => {
      ev.preventDefault();
      const st = document.getElementById('run-all-status');
      const endpoints = ['/checkout?nplus1=1', '/orders', '/orders?optimized=1', '/slow-sql', '/memory', '/slow-api', '/errors', '/cache'];
      st.textContent = 'Running ' + endpoints.length + ' scenarios...';
      let ok = 0;
      for (const ep of endpoints) {
        try {
          const r = await fetch(ep);
          if (r.ok) ok++;
        } catch (_) {}
      }
      st.textContent = 'Done (' + ok + '/' + endpoints.length + ' OK) -- open inspectord DevTools UI!';
    });
  </script>
</body>
</html>
HTML;
    exit;
}

header('Content-Type: application/json');

if ($uri === '/checkout') {
    $nPlusOne = (($_GET['nplus1'] ?? '0') === '1');
    $parallel = runParallelCatalogChecks($catalogUrl);
    $billing = callBillingCharge($billingUrl, $nPlusOne);
    echo json_encode([
        'service' => 'gateway',
        'endpoint' => '/checkout',
        'traceparent' => function_exists('inspector_traceparent') ? inspector_traceparent() : '',
        'parallel' => $parallel,
        'billing' => $billing,
    ]);
    exit;
}

if ($uri === '/orders') {
    $optimized = (($_GET['optimized'] ?? '0') === '1');
    $pdo = gatewayDb($dbPath);
    $orders = $optimized ? fetchOrdersOptimized($pdo) : fetchOrdersNPlusOne($pdo);
    echo json_encode([
        'service' => 'gateway',
        'endpoint' => '/orders',
        'optimized' => $optimized,
        'order_count' => count($orders),
        'traceparent' => function_exists('inspector_traceparent') ? inspector_traceparent() : '',
    ]);
    exit;
}

if ($uri === '/slow-sql') {
    $pdo = gatewayDb($dbPath);
    $sum = (int) $pdo->query(
        'WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 180000) ' .
        'SELECT SUM(x * x % 97) FROM cnt'
    )->fetchColumn();
    echo json_encode([
        'service' => 'gateway',
        'endpoint' => '/slow-sql',
        'checksum' => $sum,
        'traceparent' => function_exists('inspector_traceparent') ? inspector_traceparent() : '',
    ]);
    exit;
}

if ($uri === '/memory') {
    $scratch = buildScratchBuffer();
    $freed = releaseScratchBuffer($scratch);
    $retained = buildRetainedReportPayload();
    echo json_encode([
        'service' => 'gateway',
        'endpoint' => '/memory',
        'retained_rows' => count($retained),
        'scratch_bytes_freed' => $freed,
        'peak_memory_bytes' => memory_get_peak_usage(true),
    ]);
    exit;
}

if ($uri === '/slow-api') {
    $ch = curl_init($billingUrl . '/slow');
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_TIMEOUT_MS, 100);
    $firstOk = curl_exec($ch);
    $firstErrno = curl_errno($ch);

    curl_setopt($ch, CURLOPT_TIMEOUT_MS, 1000);
    $retryRaw = curl_exec($ch);
    $retryCode = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);

    echo json_encode([
        'service' => 'gateway',
        'endpoint' => '/slow-api',
        'first_ok' => ($firstOk !== false),
        'first_errno' => $firstErrno,
        'retry_http_code' => $retryCode,
        'retry_body' => is_string($retryRaw) ? json_decode($retryRaw, true) : null,
    ]);
    exit;
}

if ($uri === '/errors') {
    $caught = 0;
    try {
        try {
            throw new InvalidArgumentException('Invalid coupon code DEMO-EXPIRED');
        } catch (Throwable $inner) {
            throw new RuntimeException('Checkout coupon validation failed', 422, $inner);
        }
    } catch (Throwable $outer) {
        $caught++;
    }

    @trigger_error('Legacy discount helper is deprecated', E_USER_DEPRECATED);

    $sqlErr = false;
    $pdo = gatewayDb($dbPath);
    try {
        $pdo->query('SELECT * FROM nonexistent_promo_table');
    } catch (Throwable $e) {
        $sqlErr = true;
    }

    echo json_encode([
        'service' => 'gateway',
        'endpoint' => '/errors',
        'caught_exceptions' => $caught,
        'sql_error_triggered' => $sqlErr,
    ]);
    exit;
}

if ($uri === '/cache') {
    if (!class_exists('Redis')) {
        echo json_encode([
            'service' => 'gateway',
            'endpoint' => '/cache',
            'redis_available' => false,
            'note' => 'Install phpredis or run via docker compose up for live Redis tracing.',
        ]);
        exit;
    }
    try {
        $r = new Redis();
        $r->connect($redisHost, $redisPort, 0.5);
        $prefix = 'inspector-demo:' . bin2hex(random_bytes(8));
        $userKey = $prefix . ':user:42';
        $counterKey = $prefix . ':hits:counter';
        $miss = $r->get($userKey);
        $r->setex($userKey, 60, json_encode(['id' => 42, 'tier' => 'pro']));
        $hits = 0;
        for ($i = 0; $i < 6; $i++) {
            if ($r->get($userKey) !== false) {
                $hits++;
            }
        }
        $pipe = $r->multi(Redis::PIPELINE);
        $pipe->incr($counterKey);
        $pipe->expire($counterKey, 60);
        $pipe->get($userKey);
        $pipe->exec();
        echo json_encode([
            'service' => 'gateway',
            'endpoint' => '/cache',
            'redis_available' => true,
            'initial_miss' => ($miss === false),
            'hits' => $hits,
        ]);
    } catch (Throwable $e) {
        echo json_encode([
            'service' => 'gateway',
            'endpoint' => '/cache',
            'redis_available' => false,
            'error' => $e->getMessage(),
        ]);
    }
    exit;
}

http_response_code(404);
echo json_encode(['service' => 'gateway', 'error' => 'Not found', 'uri' => $uri]);
