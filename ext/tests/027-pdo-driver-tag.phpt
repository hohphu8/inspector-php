--TEST--
inspector tags PDO queries with driver=pdo without mysqli loaded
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
declare(strict_types=1);

$php = PHP_BINARY;
$extDir = PHP_EXTENSION_DIR;
$ext = realpath(__DIR__ . '/../modules/inspector.so');

$script = sys_get_temp_dir() . '/inspector_pdo_driver_' . getmypid() . '.php';
file_put_contents($script, <<<'PHP'
<?php
declare(strict_types=1);
echo "mysqli_loaded=" . (extension_loaded('mysqli') ? 'yes' : 'no') . "\n";
$pdo = new PDO('sqlite::memory:');
$pdo->exec('CREATE TABLE t (id INTEGER)');
$pdo->query('SELECT 1')->fetchAll();
$qs = inspector_queries();
echo "pdo_count=" . count($qs) . "\n";
echo "pdo_driver0=" . ($qs[0]['driver'] ?? 'missing') . "\n";
echo "pdo_driver1=" . ($qs[1]['driver'] ?? 'missing') . "\n";
PHP);

$cmd = sprintf(
    '%s -n -d extension=%s -d extension=%s -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on %s 2>&1',
    escapeshellarg($php),
    escapeshellarg($extDir . '/pdo.so'),
    escapeshellarg($extDir . '/pdo_sqlite.so'),
    escapeshellarg($ext),
    escapeshellarg($script)
);
exec($cmd, $out, $rc);
@unlink($script);

echo "rc=" . $rc . "\n";
echo implode("\n", $out) . "\n";
?>
--INI--
inspector.enabled=1
inspector.mode=always_on
--EXPECT--
rc=0
mysqli_loaded=no
pdo_count=2
pdo_driver0=pdo
pdo_driver1=pdo
