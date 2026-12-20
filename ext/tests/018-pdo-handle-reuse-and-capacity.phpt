--TEST--
inspector resolves PDOStatement SQL across query() handle reuse and >4096 prepared statements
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
$dir = sys_get_temp_dir() . '/inspector_pdo_reuse_phpt_' . getmypid();
@mkdir($dir, 0777, true);

$script = $dir . '/pdo_reuse.php';
file_put_contents($script, <<<'PHP'
<?php
$db = new PDO('sqlite::memory:');

// 1. prepare -> unset -> query() reusing handle -> closeCursor -> execute()
$old = $db->prepare('SELECT 1 AS old');
unset($old);
$new = $db->query('SELECT 2 AS current');
$new->closeCursor();
$new->execute();

// 2. Direct query() -> closeCursor -> execute() with no prior prepare
$direct = $db->query('SELECT 3 AS direct_only');
$direct->closeCursor();
$direct->execute();

// 3. >4096 prepared statements: both recycled and extra handles resolve cleanly
$stmts = [];
for ($i = 0; $i < 4096; $i++) {
    $stmts[] = $db->prepare("SELECT $i AS k");
}
unset($stmts[0]);
$recycled = $db->prepare('SELECT 10000 AS recycled');
$recycled->execute();
$extra = $db->prepare('SELECT 10001 AS extra');
$extra->execute();

$queries = inspector_queries();
$st = inspector_status();
echo "count=" . count($queries) . " dropped=" . $st['dropped_queries'] . "\n";
foreach ($queries as $q) {
    echo $q['op'] . "|" . $q['sql'] . "\n";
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
count=6 dropped=0
query|SELECT 2 AS current
execute|SELECT 2 AS current
query|SELECT 3 AS direct_only
execute|SELECT 3 AS direct_only
execute|SELECT 10000 AS recycled
execute|SELECT 10001 AS extra
