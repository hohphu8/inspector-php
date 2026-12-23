--TEST--
inspector handles curl_multi edge cases: no info_read, unstarted cancel, file://, WRITEFUNCTION exception, and early unset
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/curl.so')) {
    echo 'skip curl extension not available in ' . $extDir;
}
if (!file_exists(__DIR__ . '/../../benchmarks/mock_http_server.py')) {
    echo 'skip mock_http_server.py not found';
}
?>
--FILE--
<?php
$dir = sys_get_temp_dir() . '/inspector_curl_multi_edge_' . getmypid();
@mkdir($dir, 0777, true);
$localFile = $dir . '/local-multi.txt';
file_put_contents($localFile, 'local-multi-body');

$mockScript = realpath(__DIR__ . '/../../benchmarks/mock_http_server.py');
$proc = proc_open(
    ['python3', $mockScript, '0'],
    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
    $pipes
);
if (!is_resource($proc)) {
    die("failed to spawn mock_http_server.py\n");
}
fclose($pipes[0]);
$readyLine = trim((string)fgets($pipes[1]));
if (!str_starts_with($readyLine, 'READY ')) {
    proc_terminate($proc);
    proc_close($proc);
    die("unexpected mock ready line: {$readyLine}\n");
}
$addr = substr($readyLine, 6);

$script = $dir . '/multi_edge.php';
file_put_contents($script, <<<PHP
<?php
\$addr = '{$addr}';

// 1. Unstarted add + remove must produce 0 records
\$mh0 = curl_multi_init();
\$unstarted = curl_init("http://{\$addr}/v1/unstarted");
curl_setopt(\$unstarted, CURLOPT_RETURNTRANSFER, true);
curl_multi_add_handle(\$mh0, \$unstarted);
curl_multi_remove_handle(\$mh0, \$unstarted);
curl_multi_close(\$mh0);

// 2. No curl_multi_info_read: ch1 finalized by remove_handle, ch2 finalized by close,
//    wrong-mh remove does NOT drop ch2, and file:// is skipped.
\$mh1 = curl_multi_init();
\$mhWrong = curl_multi_init();
\$ch1 = curl_init("http://{\$addr}/v1/via-remove");
curl_setopt(\$ch1, CURLOPT_RETURNTRANSFER, true);
\$ch2 = curl_init("http://{\$addr}/v1/via-close");
curl_setopt(\$ch2, CURLOPT_RETURNTRANSFER, true);
\$fch = curl_init("file://{$localFile}");
curl_setopt(\$fch, CURLOPT_RETURNTRANSFER, true);
curl_multi_add_handle(\$mh1, \$ch1);
curl_multi_add_handle(\$mh1, \$ch2);
curl_multi_add_handle(\$mh1, \$fch);

// Wrong multi handle remove must not lose ch2
@curl_multi_remove_handle(\$mhWrong, \$ch2);

\$running = 0;
do {
    \$st = curl_multi_exec(\$mh1, \$running);
    if (\$running > 0 && \$st === CURLM_OK) {
        curl_multi_select(\$mh1, 0.05);
    }
} while (\$running > 0 && \$st === CURLM_OK);

curl_multi_remove_handle(\$mh1, \$ch1);
curl_multi_remove_handle(\$mh1, \$fch);
// Leave ch2 attached to be finalized by curl_multi_close
curl_multi_close(\$mh1);
curl_multi_close(\$mhWrong);

// 3. WRITEFUNCTION exception during curl_multi_exec:
//    fast throwing handle marked error=1, slower healthy sibling continued and marked error=0.
\$mhEx = curl_multi_init();
\$chBad = curl_init("http://{\$addr}/v1/thrower?delay_ms=1");
curl_setopt(\$chBad, CURLOPT_WRITEFUNCTION, function (\$ch, \$data) {
    throw new RuntimeException('boom-write');
});
\$chGood = curl_init("http://{\$addr}/v1/sibling-ok?delay_ms=40");
curl_setopt(\$chGood, CURLOPT_RETURNTRANSFER, true);
curl_multi_add_handle(\$mhEx, \$chBad);
curl_multi_add_handle(\$mhEx, \$chGood);

\$caught = false;
\$running = 0;
do {
    try {
        \$st = curl_multi_exec(\$mhEx, \$running);
    } catch (RuntimeException \$e) {
        \$caught = (\$e->getMessage() === 'boom-write');
        // Drain done handles immediately after exception so chBad gets error=1
        while ((\$info = curl_multi_info_read(\$mhEx)) !== false) {
            curl_multi_remove_handle(\$mhEx, \$info['handle']);
        }
        // Remove chBad if still pending (if write aborted before CURLMSG_DONE)
        curl_multi_remove_handle(\$mhEx, \$chBad);
        \$st = CURLM_OK;
        \$running = 1;
        continue;
    }
    while ((\$info = curl_multi_info_read(\$mhEx)) !== false) {
        curl_multi_remove_handle(\$mhEx, \$info['handle']);
    }
    if (\$running > 0 && \$st === CURLM_OK) {
        curl_multi_select(\$mhEx, 0.05);
    }
} while (\$running > 0 && \$st === CURLM_OK);
curl_multi_close(\$mhEx);
echo "caught=" . (\$caught ? 1 : 0) . "\n";

// 4. Reverse throw order with 0-arg closure: fast healthy sibling finishes first, slow bad throws,
//    and extra curl_multi_exec runs before reading DONE -> good stays err=0, bad stays err=1.
\$mhRev = curl_multi_init();
\$chFastGood = curl_init("http://{\$addr}/v1/rev-good?delay_ms=2");
curl_setopt(\$chFastGood, CURLOPT_RETURNTRANSFER, true);
\$chSlowBad = curl_init("http://{\$addr}/v1/rev-bad?delay_ms=35");
curl_setopt(\$chSlowBad, CURLOPT_WRITEFUNCTION, function () {
    throw new RuntimeException('rev-boom');
});
curl_multi_add_handle(\$mhRev, \$chFastGood);
curl_multi_add_handle(\$mhRev, \$chSlowBad);
\$revCaught = false;
\$running = 0;
try {
    do {
        \$st = curl_multi_exec(\$mhRev, \$running);
        if (\$running > 0 && \$st === CURLM_OK) curl_multi_select(\$mhRev, 0.05);
    } while (\$running > 0 && \$st === CURLM_OK);
} catch (RuntimeException \$e) {
    \$revCaught = (\$e->getMessage() === 'rev-boom');
}
// Extra exec tick before reading DONE must NOT wipe rev-bad's callback error
do {
    \$st = curl_multi_exec(\$mhRev, \$running);
    if (\$running > 0 && \$st === CURLM_OK) curl_multi_select(\$mhRev, 0.05);
} while (\$running > 0 && \$st === CURLM_OK);
while ((\$info = curl_multi_info_read(\$mhRev)) !== false) {
    curl_multi_remove_handle(\$mhRev, \$info['handle']);
}
curl_multi_close(\$mhRev);
echo "rev_caught=" . (\$revCaught ? 1 : 0) . "\n";

// 5. Short-write (WRITEFUNCTION => 0) removed WITHOUT curl_multi_info_read must be flagged err=1.
\$mhSw = curl_multi_init();
\$chSw = curl_init("http://{\$addr}/v1/short-noread");
curl_setopt(\$chSw, CURLOPT_WRITEFUNCTION, fn() => 0);
curl_multi_add_handle(\$mhSw, \$chSw);
\$running = 0;
do {
    \$st = curl_multi_exec(\$mhSw, \$running);
    if (\$running > 0 && \$st === CURLM_OK) curl_multi_select(\$mhSw, 0.05);
} while (\$running > 0 && \$st === CURLM_OK);
curl_multi_remove_handle(\$mhSw, \$chSw);
curl_multi_close(\$mhSw);

// 6. Callback catches inner exception & mutates chunk before returning original len -> err=0.
function innerBoom(): void { throw new RuntimeException('inner'); }
\$mhCtrl = curl_multi_init();
\$chCaught = curl_init("http://{\$addr}/v1/cb-caught");
curl_setopt(\$chCaught, CURLOPT_WRITEFUNCTION, function (\$ch, \$chunk) {
    try { innerBoom(); } catch (RuntimeException \$e) {}
    return strlen(\$chunk);
});
\$chEdited = curl_init("http://{\$addr}/v1/cb-edited");
curl_setopt(\$chEdited, CURLOPT_WRITEFUNCTION, function (\$ch, \$chunk) {
    \$n = strlen(\$chunk);
    \$chunk = trim(\$chunk);
    return \$n;
});
\$chFalse = curl_init("http://{\$addr}/v1/cb-false-noread");
curl_setopt(\$chFalse, CURLOPT_WRITEFUNCTION, fn(\$ch, \$chunk) => false);
curl_multi_add_handle(\$mhCtrl, \$chCaught);
curl_multi_add_handle(\$mhCtrl, \$chEdited);
curl_multi_add_handle(\$mhCtrl, \$chFalse);
\$running = 0;
do {
    \$st = curl_multi_exec(\$mhCtrl, \$running);
    if (\$running > 0 && \$st === CURLM_OK) curl_multi_select(\$mhCtrl, 0.05);
} while (\$running > 0 && \$st === CURLM_OK);
curl_multi_remove_handle(\$mhCtrl, \$chCaught);
curl_multi_remove_handle(\$mhCtrl, \$chEdited);
curl_multi_remove_handle(\$mhCtrl, \$chFalse);
curl_multi_close(\$mhCtrl);

// 7. Early unset of CurlHandle before curl_multi_close must not crash and must free pending quota.
\$mhDrop = curl_multi_init();
\$chDrop = curl_init("http://{\$addr}/v1/dropped-before-close");
curl_setopt(\$chDrop, CURLOPT_RETURNTRANSFER, true);
curl_multi_add_handle(\$mhDrop, \$chDrop);
unset(\$chDrop);
curl_multi_close(\$mhDrop);
echo "weakref_safe=1\n";

\$reqs = inspector_http_requests();
echo "count=" . count(\$reqs) . "\n";
usort(\$reqs, fn(\$a, \$b) => strcmp(\$a['path'], \$b['path']));
foreach (\$reqs as \$r) {
    printf(
        "%s|%d|err=%d|async=%d\n",
        \$r['path'],
        \$r['status_code'],
        \$r['error'] ? 1 : 0,
        \$r['async'] ? 1 : 0
    );
}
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

proc_terminate($proc);
fclose($pipes[1]);
fclose($pipes[2]);
proc_close($proc);
@unlink($script);
@unlink($localFile);
@rmdir($dir);
?>
--EXPECT--
caught=1
rev_caught=1
weakref_safe=1
count=10
/v1/cb-caught|200|err=0|async=1
/v1/cb-edited|200|err=0|async=1
/v1/cb-false-noread|200|err=1|async=1
/v1/rev-bad|200|err=1|async=1
/v1/rev-good|200|err=0|async=1
/v1/short-noread|200|err=1|async=1
/v1/sibling-ok|200|err=0|async=1
/v1/thrower|200|err=1|async=1
/v1/via-close|200|err=0|async=1
/v1/via-remove|200|err=0|async=1
