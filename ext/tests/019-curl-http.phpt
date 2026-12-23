--TEST--
inspector captures curl_exec HTTP timings, status, errors, redirects, and handle reuse in always_on and deep modes
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/curl.so')) {
    echo 'skip curl extension not available in ' . $extDir;
}
if (!function_exists('pcntl_fork')) {
    echo 'skip pcntl_fork required';
}
?>
--FILE--
<?php
$dir = sys_get_temp_dir() . '/inspector_curl_phpt_' . getmypid();
@mkdir($dir, 0777, true);

// Start a lightweight single-process local mock HTTP server in a child process.
$srv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$addr = stream_socket_get_name($srv, false);
$pid = pcntl_fork();
if ($pid === 0) {
    // Handle requests until the parent sends /__quit.
    while (true) {
        $conn = @stream_socket_accept($srv, 5);
        if (!$conn) break;
        stream_set_timeout($conn, 2);
        $quit = false;
        while (!feof($conn)) {
            $req = '';
            while (!str_contains($req, "\r\n\r\n")) {
                $chunk = fread($conn, 4096);
                if ($chunk === '' || $chunk === false) break;
                $req .= $chunk;
            }
            if ($req === '') break;
            if (preg_match('/Content-Length:\s*(\d+)/i', $req, $clm)) {
                $cl = (int)$clm[1];
                $hdrEnd = strpos($req, "\r\n\r\n") + 4;
                $have = strlen($req) - $hdrEnd;
                while ($have < $cl) {
                    $chunk = fread($conn, $cl - $have);
                    if ($chunk === '' || $chunk === false) break;
                    $have += strlen($chunk);
                }
            }
            $line = strtok($req, "\r\n");
            $parts = explode(' ', $line);
            $path = $parts[1] ?? '/';
            if ($path === '/__quit') {
                fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                $quit = true;
                break;
            } elseif ($path === '/redir') {
                fwrite($conn, "HTTP/1.1 302 Found\r\nLocation: http://{$addr}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                break;
            } elseif ($path === '/not-found') {
                $b = 'missing';
                fwrite($conn, "HTTP/1.1 404 Not Found\r\nContent-Length: " . strlen($b) . "\r\nConnection: close\r\n\r\n{$b}");
                break;
            } elseif ($path === '/boom') {
                $b = 'server error';
                fwrite($conn, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: " . strlen($b) . "\r\nConnection: close\r\n\r\n{$b}");
                break;
            } else {
                $b = 'ok-payload';
                fwrite($conn, "HTTP/1.1 200 OK\r\nContent-Length: " . strlen($b) . "\r\nConnection: keep-alive\r\n\r\n{$b}");
            }
        }
        fclose($conn);
        if ($quit) break;
    }
    fclose($srv);
    exit(0);
}
fclose($srv);

$script = $dir . '/curl_test.php';
file_put_contents($script, <<<PHP
<?php
\$addr = '{$addr}';
function runHttp(string \$addr): void {
    \$ch = curl_init();
    curl_setopt(\$ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt(\$ch, CURLOPT_FOLLOWLOCATION, true);

    // 1. GET 200
    curl_setopt(\$ch, CURLOPT_URL, "http://{\$addr}/v1/items/1");
    curl_exec(\$ch);

    // 2. POST 200 reusing same handle & keep-alive connection
    curl_setopt(\$ch, CURLOPT_URL, "http://{\$addr}/v1/items/2");
    curl_setopt(\$ch, CURLOPT_POST, true);
    curl_setopt(\$ch, CURLOPT_POSTFIELDS, 'hello=world');
    curl_exec(\$ch);

    // 3. Redirect 302 -> /final (GET)
    curl_setopt(\$ch, CURLOPT_HTTPGET, true);
    curl_setopt(\$ch, CURLOPT_URL, "http://{\$addr}/redir");
    curl_exec(\$ch);

    // 4. 404 & 500
    curl_setopt(\$ch, CURLOPT_URL, "http://{\$addr}/not-found");
    curl_exec(\$ch);
    curl_setopt(\$ch, CURLOPT_URL, "http://{\$addr}/boom");
    curl_exec(\$ch);

    // 5. Connection error
    \$bad = curl_init("http://127.0.0.1:1/unreachable");
    curl_setopt(\$bad, CURLOPT_RETURNTRANSFER, true);
    curl_setopt(\$bad, CURLOPT_TIMEOUT_MS, 50);
    @curl_exec(\$bad);
}

runHttp(\$addr);
\$reqs = inspector_http_requests();
\$st = inspector_status();
echo "mode=" . \$st['mode'] . " count=" . count(\$reqs) . " stat=" . \$st['http_count'] . "\n";
foreach (\$reqs as \$r) {
    printf(
        "%s|%s|%d|%d|redir=%d|err=%d|hreuse=%d|dl=%d|ul=%d|fn=%s\n",
        \$r['method'],
        \$r['path'],
        \$r['status_code'],
        \$r['curl_errno'] > 0 ? 1 : 0,
        \$r['redirect_count'],
        \$r['error'] ? 1 : 0,
        \$r['handle_reused'] ? 1 : 0,
        \$r['download_bytes'],
        \$r['upload_bytes'],
        \$r['origin_func']
    );
}
if (\$st['mode'] === 'deep') {
    // Ensure internal probe calls to curl_getinfo / curl_errno were NOT traced.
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

// Shut down mock server cleanly.
$q = @stream_socket_client("tcp://{$addr}", $e1, $e2, 1);
if ($q) {
    fwrite($q, "GET /__quit HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    fread($q, 128);
    fclose($q);
}
pcntl_waitpid($pid, $status);
@unlink($script);
@rmdir($dir);
?>
--EXPECT--
mode=always_on count=6 stat=6
GET|/v1/items/1|200|0|redir=0|err=0|hreuse=0|dl=10|ul=0|fn=runHttp
POST|/v1/items/2|200|0|redir=0|err=0|hreuse=1|dl=10|ul=11|fn=runHttp
GET|/final|200|0|redir=1|err=0|hreuse=1|dl=10|ul=0|fn=runHttp
GET|/not-found|404|0|redir=0|err=1|hreuse=1|dl=7|ul=0|fn=runHttp
GET|/boom|500|0|redir=0|err=1|hreuse=1|dl=12|ul=0|fn=runHttp
GET|/unreachable|0|1|redir=0|err=1|hreuse=0|dl=0|ul=0|fn=runHttp
mode=deep count=6 stat=6
GET|/v1/items/1|200|0|redir=0|err=0|hreuse=0|dl=10|ul=0|fn=runHttp
POST|/v1/items/2|200|0|redir=0|err=0|hreuse=1|dl=10|ul=11|fn=runHttp
GET|/final|200|0|redir=1|err=0|hreuse=1|dl=10|ul=0|fn=runHttp
GET|/not-found|404|0|redir=0|err=1|hreuse=1|dl=7|ul=0|fn=runHttp
GET|/boom|500|0|redir=0|err=1|hreuse=1|dl=12|ul=0|fn=runHttp
GET|/unreachable|0|1|redir=0|err=1|hreuse=0|dl=0|ul=0|fn=runHttp
probe_leaked=0
