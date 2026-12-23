--TEST--
inspector resolves curl_exec app origin skipping /vendor/ and sanitizes credentials, query, and path secrets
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
$dir = sys_get_temp_dir() . '/inspector_curl_origin_phpt_' . getmypid();
@mkdir($dir . '/vendor/guzzle', 0777, true);
@mkdir($dir . '/app', 0777, true);

file_put_contents($dir . '/vendor/guzzle/CurlHandler.php', <<<'PHP'
<?php
function vendor_send_http(string $url): void {
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_TIMEOUT_MS, 50);
    @curl_exec($ch);
}
PHP
);

file_put_contents($dir . '/app/PaymentService.php', <<<'PHP'
<?php
require __DIR__ . '/../vendor/guzzle/CurlHandler.php';

function chargeCustomer(): void {
    vendor_send_http('http://alice:supersecret@127.0.0.1:1/v1/tokens/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig/keys/sk_live_1234567890abcdef?api_key=leak#frag');
}

chargeCustomer();
$reqs = inspector_http_requests();
echo "count=" . count($reqs) . "\n";
$r = $reqs[0];
echo "host=" . $r['host'] . "\n";
echo "path=" . $r['path'] . "\n";
echo "origin_file=" . basename($r['origin_file']) . "\n";
echo "origin_func=" . $r['origin_func'] . "\n";
echo "error=" . ($r['error'] ? 'yes' : 'no') . "\n";
PHP
);

$extDir = PHP_EXTENSION_DIR;
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$cmd = sprintf(
    '%s -n -d extension=%s -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on %s',
    escapeshellarg(PHP_BINARY),
    escapeshellarg($extDir . '/curl.so'),
    escapeshellarg($extPath),
    escapeshellarg($dir . '/app/PaymentService.php')
);
echo shell_exec($cmd);

@unlink($dir . '/vendor/guzzle/CurlHandler.php');
@unlink($dir . '/app/PaymentService.php');
@rmdir($dir . '/vendor/guzzle');
@rmdir($dir . '/vendor');
@rmdir($dir . '/app');
@rmdir($dir);
?>
--EXPECT--
count=1
host=127.0.0.1:1
path=/v1/tokens/<redacted>/keys/<redacted>
origin_file=PaymentService.php
origin_func=chargeCustomer
error=yes
