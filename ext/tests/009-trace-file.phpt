--TEST--
inspector writes a valid binary .itrace file on request shutdown
--EXTENSIONS--
inspector
--FILE--
<?php
$dir = sys_get_temp_dir() . '/inspector_phpt_' . getmypid();
@mkdir($dir, 0777, true);

$script = $dir . '/run.php';
file_put_contents($script, <<<'PHP'
<?php
function leaf(int $n): int { return $n * 2; }
function root(): int { return leaf(21); }
echo root();
PHP
);

$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$cmd = sprintf(
    '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on -d inspector.trace_dir=%s %s',
    escapeshellarg(PHP_BINARY),
    escapeshellarg($extPath),
    escapeshellarg($dir),
    escapeshellarg($script)
);

$out = shell_exec($cmd);
var_dump($out);

$files = glob($dir . '/trace_*.itrace');
var_dump(count($files));

$raw = file_get_contents($files[0]);
var_dump(substr($raw, 0, 8) === "INSPTRC\0");

$hdr = unpack('vversion/Cmode/Cflags/Vpid/Pwall/Pdur/Pmem/Pdropped/Vsyms/Vevts/vmlen/vulen/Vqcnt', substr($raw, 8, 56));
var_dump($hdr['version']);
var_dump($hdr['mode']);
var_dump($hdr['syms']);
var_dump($hdr['evts']);
var_dump($hdr['qcnt']);
var_dump($hdr['mem'] > 0);
var_dump(substr($raw, 64, $hdr['mlen']));

foreach ($files as $f) {
    @unlink($f);
}
@unlink($script);
@rmdir($dir);
?>
--EXPECT--
string(2) "42"
int(1)
bool(true)
int(3)
int(0)
int(2)
int(6)
int(0)
bool(true)
string(3) "CLI"
