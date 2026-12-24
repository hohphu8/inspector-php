--TEST--
inspector loads and traces cleanly without mysqli installed
--EXTENSIONS--
inspector
--FILE--
<?php
declare(strict_types=1);

$php = PHP_BINARY;
$ext = realpath(__DIR__ . '/../modules/inspector.so');

$codeNoMysqli = <<<'PHP'
echo "mysqli_loaded=" . (extension_loaded('mysqli') ? 'yes' : 'no') . "\n";
$st = inspector_status();
echo "inspector_active=" . ($st['active'] ? 'yes' : 'no') . "\n";
function hello(): int { return 42; }
echo "res=" . hello() . "\n";
echo "queries=" . count(inspector_queries()) . "\n";
PHP;

$tmpScript = sys_get_temp_dir() . '/inspector_no_mysqli_' . getmypid() . '.php';
file_put_contents($tmpScript, "<?php\n" . $codeNoMysqli);
$cmd = sprintf(
    '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on %s 2>&1',
    escapeshellarg($php),
    escapeshellarg($ext),
    escapeshellarg($tmpScript)
);
exec($cmd, $out, $rc);
@unlink($tmpScript);

echo "rc=" . $rc . "\n";
echo implode("\n", $out) . "\n";
?>
--INI--
inspector.enabled=1
inspector.mode=always_on
--EXPECT--
rc=0
mysqli_loaded=no
inspector_active=yes
res=42
queries=0
