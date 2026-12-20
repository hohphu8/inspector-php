--TEST--
inspector captures failed PDO::prepare errors (exception and silent) and reports overflow incomplete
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
$dir = sys_get_temp_dir() . '/inspector_prep_err_phpt_' . getmypid();
@mkdir($dir, 0777, true);

$script = $dir . '/prep_err.php';
file_put_contents($script, <<<'PHP'
<?php
function runBrokenPrepareException(PDO $pdo): void {
    try {
        $pdo->prepare('SELECT * FROM missing_inspector_tbl WHERE id = ?');
    } catch (PDOException $e) {
        // expected
    }
}

function runBrokenPrepareSilent(PDO $pdo): void {
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_SILENT);
    $res = @$pdo->prepare('SELECT * FROM missing_silent_tbl WHERE id = ?');
    var_dump($res === false);
}

$pdo = new PDO('sqlite::memory:');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
runBrokenPrepareException($pdo);
runBrokenPrepareSilent($pdo);

function noop(): void {}
for ($i = 0; $i < 5; $i++) {
    noop();
}

$queries = inspector_queries();
echo "query_count=" . count($queries) . "\n";
foreach ($queries as $q) {
    echo $q['op'] . "|" . ($q['error'] ? 'err' : 'ok') . "|" . $q['origin_func'] . "|" . $q['sql'] . "\n";
}
$st = inspector_status();
echo "dropped_gt_0=" . ($st['dropped_count'] > 0 ? 'yes' : 'no') . "\n";
echo "incomplete=" . ($st['incomplete'] ? 'yes' : 'no') . "\n";
PHP
);

$extDir = PHP_EXTENSION_DIR;
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$cmd = sprintf(
    '%s -n -d extension=%s -d extension=%s -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on -d inspector.buffer_capacity=4 %s',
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
bool(true)
query_count=2
prepare|err|runBrokenPrepareException|SELECT * FROM missing_inspector_tbl WHERE id = ?
prepare|err|runBrokenPrepareSilent|SELECT * FROM missing_silent_tbl WHERE id = ?
dropped_gt_0=yes
incomplete=yes
