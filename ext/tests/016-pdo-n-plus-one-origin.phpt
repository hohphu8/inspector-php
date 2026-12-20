--TEST--
inspector resolves app origin skipping /vendor/ and detects N+1 in .itrace v2
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/pdo.so') || !file_exists($extDir . '/pdo_sqlite.so')) {
    echo 'skip pdo_sqlite extension not available in ' . $extDir;
}
$dumpBin = realpath(__DIR__ . '/../../build/cli/inspector-dump');
if (!$dumpBin || !is_executable($dumpBin)) {
    echo 'skip inspector-dump binary not built';
}
?>
--FILE--
<?php
$dir = sys_get_temp_dir() . '/inspector_n1_phpt_' . getmypid();
$vendorDir = $dir . '/vendor/orm';
$traceDir = $dir . '/traces';
@mkdir($vendorDir, 0777, true);
@mkdir($traceDir, 0777, true);

$vendorFile = $vendorDir . '/Connection.php';
file_put_contents($vendorFile, <<<'PHP'
<?php
namespace Vendor\Orm;

class Connection {
    private \PDO $pdo;
    public function __construct(\PDO $pdo) { $this->pdo = $pdo; }
    public function selectOne(string $sql, array $params): array|false {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->fetch(\PDO::FETCH_ASSOC);
    }
}
PHP
);

$appFile = $dir . '/app.php';
file_put_contents($appFile, <<<'PHP'
<?php
require __DIR__ . '/vendor/orm/Connection.php';

class OrderController {
    public function show(\Vendor\Orm\Connection $db, array $ids): int {
        $found = 0;
        foreach ($ids as $id) {
            if ($db->selectOne('SELECT id, total FROM orders WHERE id = ?', [$id])) {
                $found++;
            }
        }
        return $found;
    }
}

$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE orders (id INTEGER PRIMARY KEY, total INT)');
$pdo->exec('INSERT INTO orders VALUES (1, 100), (2, 200), (3, 300), (4, 400)');

$ctrl = new OrderController();
$count = $ctrl->show(new \Vendor\Orm\Connection($pdo), [1, 2, 3, 4]);
echo "found=$count\n";

$qs = inspector_queries();
$selects = array_values(array_filter($qs, fn($q) => str_starts_with($q['sql'], 'SELECT')));
echo "selects=" . count($selects) . "\n";
echo "origin_file=" . basename($selects[0]['origin_file']) . "\n";
echo "origin_func=" . $selects[0]['origin_func'] . "\n";
echo "origin_line=" . $selects[0]['origin_line'] . "\n";
PHP
);

$extDir = PHP_EXTENSION_DIR;
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$dumpBin = realpath(__DIR__ . '/../../build/cli/inspector-dump');

$cmd = sprintf(
    '%s -n -d extension=%s -d extension=%s -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on -d inspector.trace_dir=%s %s',
    escapeshellarg(PHP_BINARY),
    escapeshellarg($extDir . '/pdo.so'),
    escapeshellarg($extDir . '/pdo_sqlite.so'),
    escapeshellarg($extPath),
    escapeshellarg($traceDir),
    escapeshellarg($appFile)
);

echo shell_exec($cmd);

$files = glob($traceDir . '/trace_*.itrace');
echo "trace_files=" . count($files) . "\n";

$dumpOut = shell_exec(sprintf('%s %s --queries', escapeshellarg($dumpBin), escapeshellarg($files[0])));
echo "has_n1_header=" . (str_contains($dumpOut, 'n+1=1') ? 'yes' : 'no') . "\n";
echo "has_x4_n1=" . (str_contains($dumpOut, '[x4') && str_contains($dumpOut, 'N+1') ? 'yes' : 'no') . "\n";
echo "has_app_origin=" . (str_contains($dumpOut, 'OrderController::show') ? 'yes' : 'no') . "\n";

foreach ($files as $f) {
    @unlink($f);
}
@unlink($appFile);
@unlink($vendorFile);
@rmdir($traceDir);
@rmdir($vendorDir);
@rmdir($dir . '/vendor');
@rmdir($dir);
?>
--EXPECT--
found=4
selects=4
origin_file=app.php
origin_func=OrderController::show
origin_line=8
trace_files=1
has_n1_header=yes
has_x4_n1=yes
has_app_origin=yes
