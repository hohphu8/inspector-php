--TEST--
inspector captures PDO exec, query, prepared execute, and query errors in always_on mode
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/pdo.so') || !file_exists($extDir . '/pdo_sqlite.so')) {
    echo 'skip pdo_sqlite extension not available in ' . $extDir;
}
?>
--FILE--
<?php
$dir = sys_get_temp_dir() . '/inspector_pdo_phpt_' . getmypid();
@mkdir($dir, 0777, true);

$script = $dir . '/pdo_test.php';
file_put_contents($script, <<<'PHP'
<?php
function runQueries(): void {
    $pdo = new PDO('sqlite::memory:');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

    $pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)');
    $ins = $pdo->prepare('INSERT INTO users (id, name) VALUES (?, ?)');
    $ins->execute([1, 'Alice']);
    $ins->execute([2, 'Bob']);

    $rows = $pdo->query('SELECT name FROM users ORDER BY id')->fetchAll(PDO::FETCH_COLUMN);
    echo implode(',', $rows) . "\n";

    try {
        $pdo->query('SELECT * FROM nonexistent_table');
    } catch (PDOException $e) {
        // Expected failure should be recorded with error=true
    }
}

runQueries();

$queries = inspector_queries();
$stats = inspector_status();
echo "count=" . count($queries) . " stat=" . $stats['query_count'] . "\n";
foreach ($queries as $q) {
    printf(
        "%s|%s|%s|%s|%d|%s\n",
        $q['op'],
        $q['sql'],
        basename($q['origin_file']),
        $q['origin_func'],
        $q['duration_ns'] >= 0 ? 1 : 0,
        $q['error'] ? 'err' : 'ok'
    );
}
PHP
);

$extDir = PHP_EXTENSION_DIR;
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$cmd = sprintf(
    '%s -n -d extension=%s -d extension=%s -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on %s',
    escapeshellarg(PHP_BINARY),
    escapeshellarg($extDir . '/pdo.so'),
    escapeshellarg($extDir . '/pdo_sqlite.so'),
    escapeshellarg($extPath),
    escapeshellarg($script)
);

echo shell_exec($cmd);

@unlink($script);
@rmdir($dir);
?>
--EXPECT--
Alice,Bob
count=5 stat=5
exec|CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)|pdo_test.php|runQueries|1|ok
execute|INSERT INTO users (id, name) VALUES (?, ?)|pdo_test.php|runQueries|1|ok
execute|INSERT INTO users (id, name) VALUES (?, ?)|pdo_test.php|runQueries|1|ok
query|SELECT name FROM users ORDER BY id|pdo_test.php|runQueries|1|ok
query|SELECT * FROM nonexistent_table|pdo_test.php|runQueries|1|err
