--TEST--
inspector captures concurrent curl_multi_* async HTTP requests, errors, handle reuse, and zero probe leakage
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
$dir = sys_get_temp_dir() . '/inspector_curl_multi_phpt_' . getmypid();
@mkdir($dir, 0777, true);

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

$script = $dir . '/multi_test.php';
file_put_contents($script, <<<PHP
<?php
\$addr = '{$addr}';

function runMultiBatch(string \$addr): void {
    \$mh = curl_multi_init();
    \$urls = [
        "http://{\$addr}/v1/fast?delay_ms=1",
        "http://{\$addr}/v1/slow-item?delay_ms=40",
        "http://{\$addr}/v1/404",
        "http://{\$addr}/v1/500",
        "http://127.0.0.1:1/unreachable",
    ];
    \$handles = [];
    foreach (\$urls as \$u) {
        \$ch = curl_init(\$u);
        curl_setopt(\$ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt(\$ch, CURLOPT_TIMEOUT_MS, 500);
        curl_multi_add_handle(\$mh, \$ch);
        \$handles[] = \$ch;
    }

    \$doneCount = 0;
    \$running = 0;
    do {
        \$status = curl_multi_exec(\$mh, \$running);
        while ((\$info = curl_multi_info_read(\$mh)) !== false) {
            if (\$info['msg'] === CURLMSG_DONE) {
                \$doneCount++;
            }
        }
        if (\$running > 0 && \$status === CURLM_OK) {
            curl_multi_select(\$mh, 0.05);
        }
    } while (\$running > 0 && \$status === CURLM_OK);

    // Drain any remaining info messages
    while ((\$info = curl_multi_info_read(\$mh)) !== false) {
        if (\$info['msg'] === CURLMSG_DONE) {
            \$doneCount++;
        }
    }

    // Reuse handle[0] in a second async request on the same multi handle
    \$reused = \$handles[0];
    foreach (\$handles as \$ch) {
        curl_multi_remove_handle(\$mh, \$ch);
    }

    curl_setopt(\$reused, CURLOPT_URL, "http://{\$addr}/v1/reused");
    curl_multi_add_handle(\$mh, \$reused);
    \$running = 0;
    do {
        \$status = curl_multi_exec(\$mh, \$running);
        while ((\$info = curl_multi_info_read(\$mh)) !== false) {
            if (\$info['msg'] === CURLMSG_DONE) {
                \$doneCount++;
            }
        }
        if (\$running > 0 && \$status === CURLM_OK) {
            curl_multi_select(\$mh, 0.05);
        }
    } while (\$running > 0 && \$status === CURLM_OK);
    while ((\$info = curl_multi_info_read(\$mh)) !== false) {
        if (\$info['msg'] === CURLMSG_DONE) {
            \$doneCount++;
        }
    }
    curl_multi_remove_handle(\$mh, \$reused);
    curl_multi_close(\$mh);
    echo "done_msgs=" . \$doneCount . "\n";
}

runMultiBatch(\$addr);
\$reqs = inspector_http_requests();
\$st = inspector_status();
echo "mode=" . \$st['mode'] . " count=" . count(\$reqs) . " stat=" . \$st['http_count'] . "\n";
usort(\$reqs, fn(\$a, \$b) => strcmp(\$a['path'], \$b['path']));
foreach (\$reqs as \$r) {
    printf(
        "%s|%s|%d|errno=%d|err=%d|async=%d|hreuse=%d|fn=%s|dur_gt0=%d\n",
        \$r['method'],
        \$r['path'],
        \$r['status_code'],
        \$r['curl_errno'] > 0 ? 1 : 0,
        \$r['error'] ? 1 : 0,
        \$r['async'] ? 1 : 0,
        \$r['handle_reused'] ? 1 : 0,
        \$r['origin_func'],
        \$r['duration_ns'] > 0 ? 1 : 0
    );
}
if (\$st['mode'] === 'deep') {
    \$leaked = 0;
    foreach (inspector_events() as \$ev) {
        if (\$ev['name'] === 'curl_getinfo' || \$ev['name'] === 'curl_errno') {
            \$leaked++;
        }
    }
    echo "probe_leaked=" . \$leaked . "\n";
}
PHP
);

$extDir = PHP_EXTENSION_DIR;
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
foreach (['always_on', 'deep'] as $mode) {
    $cmd = sprintf(
        '%s -n -d extension=%s -d extension=%s -d inspector.enabled=1 -d inspector.mode=%s %s',
        escapeshellarg(PHP_BINARY),
        escapeshellarg($extDir . '/curl.so'),
        escapeshellarg($extPath),
        escapeshellarg($mode),
        escapeshellarg($script)
    );
    echo shell_exec($cmd);
}

proc_terminate($proc);
fclose($pipes[1]);
fclose($pipes[2]);
proc_close($proc);
@unlink($script);
@rmdir($dir);
?>
--EXPECT--
done_msgs=6
mode=always_on count=6 stat=6
GET|/unreachable|0|errno=1|err=1|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
GET|/v1/404|404|errno=0|err=1|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
GET|/v1/500|500|errno=0|err=1|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
GET|/v1/fast|200|errno=0|err=0|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
GET|/v1/reused|200|errno=0|err=0|async=1|hreuse=1|fn=runMultiBatch|dur_gt0=1
GET|/v1/slow-item|200|errno=0|err=0|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
done_msgs=6
mode=deep count=6 stat=6
GET|/unreachable|0|errno=1|err=1|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
GET|/v1/404|404|errno=0|err=1|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
GET|/v1/500|500|errno=0|err=1|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
GET|/v1/fast|200|errno=0|err=0|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
GET|/v1/reused|200|errno=0|err=0|async=1|hreuse=1|fn=runMultiBatch|dur_gt0=1
GET|/v1/slow-item|200|errno=0|err=0|async=1|hreuse=0|fn=runMultiBatch|dur_gt0=1
probe_leaked=0
