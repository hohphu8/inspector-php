<?php

declare(strict_types=1);

// Demo Service 2: billing (ledger SQL + downstream HTTP call to catalog + slow timeout target).

header('Content-Type: application/json');

$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$catalogUrl = rtrim(getenv('CATALOG_URL') ?: 'http://127.0.0.1:8082', '/');
$dbPath = getenv('DEMO_DB_DIR') ? rtrim((string) getenv('DEMO_DB_DIR'), '/') . '/billing.sqlite' : ':memory:';

function billingDb(string $path): PDO {
    $pdo = new PDO($path === ':memory:' ? 'sqlite::memory:' : 'sqlite:' . $path);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec('CREATE TABLE IF NOT EXISTS invoices (id INTEGER PRIMARY KEY AUTOINCREMENT, order_ref TEXT, amount_cents INTEGER, created_at INTEGER)');
    return $pdo;
}

function fetchCatalogPricing(string $catalogUrl, bool $nPlusOne): array {
    $ch = curl_init($catalogUrl . '/items' . ($nPlusOne ? '?nplus1=1' : ''));
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_TIMEOUT, 3);
    $raw = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    return ['http_code' => $code, 'data' => is_string($raw) ? json_decode($raw, true) : null];
}

function recordInvoice(PDO $pdo, string $ref, int $amount): int {
    $stmt = $pdo->prepare('INSERT INTO invoices (order_ref, amount_cents, created_at) VALUES (?, ?, ?)');
    $stmt->execute([$ref, $amount, time()]);
    usleep(2500);
    return (int) $pdo->lastInsertId();
}

if ($uri === '/charge') {
    $nPlusOne = (($_GET['nplus1'] ?? '0') === '1');
    $catalog = fetchCatalogPricing($catalogUrl, $nPlusOne);
    $total = 0;
    foreach (($catalog['data']['items'] ?? []) as $item) {
        $total += (int) ($item['price_cents'] ?? 0);
    }
    $pdo = billingDb($dbPath);
    $invoiceId = recordInvoice($pdo, 'ORD-' . substr(md5((string) microtime(true)), 0, 8), $total);
    echo json_encode([
        'service' => 'billing',
        'endpoint' => '/charge',
        'invoice_id' => $invoiceId,
        'amount_cents' => $total,
        'catalog_status' => $catalog['http_code'],
        'traceparent' => function_exists('inspector_traceparent') ? inspector_traceparent() : '',
    ]);
    exit;
}

if ($uri === '/slow') {
    usleep(240000);
    echo json_encode([
        'service' => 'billing',
        'endpoint' => '/slow',
        'status' => 'delayed_ok',
    ]);
    exit;
}

echo json_encode(['service' => 'billing', 'status' => 'ok']);
