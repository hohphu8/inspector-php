<?php

declare(strict_types=1);

// Demo Service 3: catalog (SQLite queries, optional N+1, fast parallel endpoints).

header('Content-Type: application/json');

$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$dbPath = getenv('DEMO_DB_DIR') ? rtrim((string) getenv('DEMO_DB_DIR'), '/') . '/catalog.sqlite' : ':memory:';

function catalogDb(string $path): PDO {
    $pdo = new PDO($path === ':memory:' ? 'sqlite::memory:' : 'sqlite:' . $path);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec('CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, sku TEXT, name TEXT, price_cents INTEGER, stock INTEGER)');
    $count = (int) $pdo->query('SELECT COUNT(*) FROM products')->fetchColumn();
    if ($count === 0) {
        $stmt = $pdo->prepare('INSERT INTO products (id, sku, name, price_cents, stock) VALUES (?, ?, ?, ?, ?)');
        for ($i = 1; $i <= 12; $i++) {
            $stmt->execute([$i, sprintf('SKU-%03d', $i), "Widget #{$i}", 1500 + $i * 250, 10 + $i]);
        }
    }
    return $pdo;
}

if (PHP_SAPI === 'cli' && ($argv[1] ?? '') === '--seed-db') {
    catalogDb($dbPath);
    exit;
}

function loadCatalogItems(PDO $pdo, bool $nPlusOne): array {
    if ($nPlusOne) {
        $ids = $pdo->query('SELECT id FROM products ORDER BY id LIMIT 8')->fetchAll(PDO::FETCH_COLUMN);
        $stmt = $pdo->prepare('SELECT id, sku, name, price_cents, stock FROM products WHERE id = ?');
        $items = [];
        foreach ($ids as $id) {
            $stmt->execute([$id]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if ($row) {
                $items[] = $row;
            }
            usleep(600);
        }
        return $items;
    }
    usleep(3000);
    return $pdo->query('SELECT id, sku, name, price_cents, stock FROM products ORDER BY id LIMIT 8')->fetchAll(PDO::FETCH_ASSOC);
}

$pdo = catalogDb($dbPath);

if ($uri === '/items') {
    $nPlusOne = (($_GET['nplus1'] ?? '0') === '1');
    $items = loadCatalogItems($pdo, $nPlusOne);
    echo json_encode([
        'service' => 'catalog',
        'endpoint' => '/items',
        'count' => count($items),
        'items' => $items,
        'traceparent' => function_exists('inspector_traceparent') ? inspector_traceparent() : '',
    ]);
    exit;
}

if ($uri === '/stock') {
    usleep(18000);
    $total = (int) $pdo->query('SELECT SUM(stock) FROM products')->fetchColumn();
    echo json_encode([
        'service' => 'catalog',
        'endpoint' => '/stock',
        'total_stock' => $total,
        'traceparent' => function_exists('inspector_traceparent') ? inspector_traceparent() : '',
    ]);
    exit;
}

if ($uri === '/shipping') {
    usleep(22000);
    echo json_encode([
        'service' => 'catalog',
        'endpoint' => '/shipping',
        'carrier' => 'express',
        'eta_days' => 2,
        'traceparent' => function_exists('inspector_traceparent') ? inspector_traceparent() : '',
    ]);
    exit;
}

echo json_encode(['service' => 'catalog', 'status' => 'ok']);
