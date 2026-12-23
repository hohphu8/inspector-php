--TEST--
inspector tracks CurlHandle reuse via weakref lifetime and ignores file:// curl transfers
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/curl.so')) {
    echo 'skip curl extension not available in ' . $extDir;
}
?>
--FILE--
<?php
$dir = sys_get_temp_dir() . '/inspector_curl_edge_phpt_' . getmypid();
@mkdir($dir, 0777, true);
$localFile = $dir . '/local-demo.txt';
file_put_contents($localFile, 'local-file-body');

$script = $dir . '/edge.php';
file_put_contents($script, <<<PHP
<?php
// 1. file:// transfer must be skipped (not recorded as HTTP error, no local path leaked)
\$fch = curl_init('file://{$localFile}');
curl_setopt(\$fch, CURLOPT_RETURNTRANSFER, true);
\$body = curl_exec(\$fch);
echo "file_len=" . strlen((string)\$body) . "\n";
unset(\$fch);

// 2. Three distinct handles destroyed after 1 call each (recycling spl_object_id) -> handle_reused=false
for (\$i = 0; \$i < 3; \$i++) {
    \$ch = curl_init('http://127.0.0.1:1/one');
    curl_setopt(\$ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt(\$ch, CURLOPT_TIMEOUT_MS, 20);
    @curl_exec(\$ch);
    unset(\$ch);
}

// 3. One handle reused across curl_reset() -> [false, true]
\$reuse = curl_init('http://127.0.0.1:1/two');
curl_setopt(\$reuse, CURLOPT_RETURNTRANSFER, true);
curl_setopt(\$reuse, CURLOPT_TIMEOUT_MS, 20);
@curl_exec(\$reuse);
curl_reset(\$reuse);
curl_setopt(\$reuse, CURLOPT_URL, 'http://127.0.0.1:1/two');
curl_setopt(\$reuse, CURLOPT_RETURNTRANSFER, true);
curl_setopt(\$reuse, CURLOPT_TIMEOUT_MS, 20);
@curl_exec(\$reuse);

\$reqs = inspector_http_requests();
echo "http_count=" . count(\$reqs) . "\n";
echo "reused=" . implode(',', array_map(fn(\$r) => \$r['handle_reused'] ? '1' : '0', \$reqs)) . "\n";
PHP
);

$extDir = PHP_EXTENSION_DIR;
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$cmd = sprintf(
    '%s -n -d extension=%s -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on %s',
    escapeshellarg(PHP_BINARY),
    escapeshellarg($extDir . '/curl.so'),
    escapeshellarg($extPath),
    escapeshellarg($script)
);
echo shell_exec($cmd);

@unlink($script);
@unlink($localFile);
@rmdir($dir);
?>
--EXPECT--
file_len=15
http_count=5
reused=0,0,0,0,1
