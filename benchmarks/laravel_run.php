<?php

// CK13: Real-world Laravel + PHP-FPM + OPcache verification & overhead benchmark.
//
// Usage:
//   php8.4 benchmarks/laravel_run.php verify [--app /tmp/inspector-laravel-lab]
//   php8.4 benchmarks/laravel_run.php bench  [--app /tmp/inspector-laravel-lab] [--rounds 5] [--workers 4]
//   php8.4 benchmarks/laravel_run.php all    [--app /tmp/inspector-laravel-lab]

declare(strict_types=1);

$root = realpath(__DIR__ . '/..');
$fpmBin = getenv('PHP_FPM_BIN') ?: '/usr/sbin/php-fpm8.4';
$extPath = $root . '/ext/modules/inspector.so';
$daemonBin = $root . '/build/daemon/inspectord';
$loadBin = $root . '/build/benchmarks/inspector_fpm_load';

$mode = 'all';
$appDir = getenv('LARAVEL_APP_DIR') ?: '/tmp/inspector-laravel-lab';
$rounds = 5;
$workers = 4;
$requestsPerRound = 200;
$warmupRequests = 40;

for ($i = 1; $i < $argc; $i++) {
    $arg = $argv[$i];
    if ($i === 1 && in_array($arg, ['verify', 'bench', 'all'], true)) {
        $mode = $arg;
    } elseif ($arg === '--app' && $i + 1 < $argc) {
        $appDir = $argv[++$i];
    } elseif ($arg === '--rounds' && $i + 1 < $argc) {
        $rounds = max(1, (int) $argv[++$i]);
    } elseif ($arg === '--workers' && $i + 1 < $argc) {
        $workers = max(1, (int) $argv[++$i]);
    } elseif ($arg === '--requests' && $i + 1 < $argc) {
        $requestsPerRound = max(10, (int) $argv[++$i]);
    } elseif ($arg === '--warmup' && $i + 1 < $argc) {
        $warmupRequests = max(0, (int) $argv[++$i]);
    } else {
        fwrite(STDERR, "Unknown argument: {$arg}\n");
        exit(2);
    }
}

$scriptPath = rtrim($appDir, '/') . '/public/index.php';
foreach ([$fpmBin, $extPath, $daemonBin, $loadBin, $scriptPath] as $reqFile) {
    if (!is_file($reqFile)) {
        fwrite(STDERR, "Required file missing: {$reqFile}\n");
        exit(1);
    }
}

$workDir = sys_get_temp_dir() . '/inspector_ck13_' . getmypid();
@mkdir($workDir, 0755, true);

/** @var array<int, array<string, mixed>> $activeProcesses */
$activeProcesses = [];
$nextProcKey = 1;

function registerProcess(array $handle): array {
    global $activeProcesses, $nextProcKey;
    $key = $nextProcKey++;
    $handle['key'] = $key;
    $activeProcesses[$key] = $handle;
    return $handle;
}

function stopProcess(array $handle, int $sig = 15, int $graceMs = 3000): void {
    global $activeProcesses;
    if (isset($handle['key'])) {
        unset($activeProcesses[$handle['key']]);
    }
    if (!isset($handle['proc']) || !is_resource($handle['proc'])) {
        return;
    }
    if (!empty($handle['pid'])) {
        @shell_exec(sprintf('kill -CONT %d 2>/dev/null', (int) $handle['pid']));
    }
    proc_terminate($handle['proc'], $sig);
    $deadline = hrtime(true) + $graceMs * 1_000_000;
    while (hrtime(true) < $deadline) {
        $st = proc_get_status($handle['proc']);
        if (!$st['running']) {
            break;
        }
        usleep(10000);
    }
    $st = proc_get_status($handle['proc']);
    if ($st['running']) {
        proc_terminate($handle['proc'], 9);
    }
    foreach ($handle['pipes'] as $p) {
        if (is_resource($p)) {
            fclose($p);
        }
    }
    proc_close($handle['proc']);
}

function stopAllProcesses(): void {
    global $activeProcesses;
    foreach (array_reverse($activeProcesses, true) as $handle) {
        stopProcess($handle);
    }
    $activeProcesses = [];
}

function cleanPath(string $path): void {
    if (is_dir($path)) {
        foreach (glob($path . '/*') ?: [] as $f) {
            cleanPath($f);
        }
        @rmdir($path);
    } elseif (file_exists($path) || is_link($path)) {
        @unlink($path);
    }
}

function waitForUnixSocketReady(string $path, int $timeoutMs = 5000): bool {
    $deadline = hrtime(true) + $timeoutMs * 1_000_000;
    while (hrtime(true) < $deadline) {
        if (file_exists($path)) {
            $probe = @stream_socket_client('unix://' . $path, $errno, $errstr, 0.1);
            if (is_resource($probe)) {
                fclose($probe);
                return true;
            }
        }
        usleep(10000);
    }
    return false;
}

function waitForTcpReady(string $host, int $port, int $timeoutMs = 5000): bool {
    $deadline = hrtime(true) + $timeoutMs * 1_000_000;
    while (hrtime(true) < $deadline) {
        $probe = @stream_socket_client("tcp://{$host}:{$port}", $errno, $errstr, 0.1);
        if (is_resource($probe)) {
            fclose($probe);
            return true;
        }
        usleep(10000);
    }
    return false;
}

function pickFreePort(): int {
    $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if (!is_resource($sock)) {
        throw new RuntimeException("Failed to pick free port: {$errstr}");
    }
    $name = stream_socket_get_name($sock, false);
    fclose($sock);
    $parts = explode(':', (string) $name);
    return (int) end($parts);
}

function sqliteScalar(string $db, string $sql): string {
    $cmd = sprintf('sqlite3 %s %s 2>/dev/null', escapeshellarg($db), escapeshellarg($sql));
    return trim((string) shell_exec($cmd));
}

function waitForTraceCount(string $db, int $expected, int $timeoutMs = 5000): int {
    $deadline = hrtime(true) + $timeoutMs * 1_000_000;
    $last = 0;
    while (hrtime(true) < $deadline) {
        $v = sqliteScalar($db, 'SELECT COUNT(*) FROM traces;');
        if ($v !== '') {
            $last = (int) $v;
            if ($last >= $expected) {
                return $last;
            }
        }
        usleep(20000);
    }
    return $last;
}

function startDaemon(string $daemonBin, string $sock, string $db, ?int $httpPort = null): array {
    $argv = [$daemonBin, '--socket', $sock, '--db', $db, '--quiet'];
    if ($httpPort === null) {
        $argv[] = '--no-http';
    } else {
        $argv[] = '--http';
        $argv[] = "127.0.0.1:{$httpPort}";
    }
    $proc = proc_open($argv, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException("Failed to start inspectord");
    }
    $status = proc_get_status($proc);
    $handle = registerProcess(['proc' => $proc, 'pipes' => $pipes, 'pid' => (int) $status['pid']]);
    if (!waitForUnixSocketReady($sock, 3000)) {
        stream_set_blocking($pipes[2], false);
        $err = (string) stream_get_contents($pipes[2]);
        stopProcess($handle, 9);
        throw new RuntimeException("inspectord socket did not become ready: {$sock}\n{$err}");
    }
    if ($httpPort !== null && !waitForTcpReady('127.0.0.1', $httpPort, 3000)) {
        stream_set_blocking($pipes[2], false);
        $err = (string) stream_get_contents($pipes[2]);
        stopProcess($handle, 9);
        throw new RuntimeException("inspectord HTTP port did not become ready: {$httpPort}\n{$err}");
    }
    return $handle;
}

function startLaravelFpm(
    string $fpmBin,
    string $workDir,
    string $tag,
    int $workers,
    array $iniArgs
): array {
    $sock = "{$workDir}/fpm_{$tag}.sock";
    $conf = "{$workDir}/fpm_{$tag}.conf";
    $pidFile = "{$workDir}/fpm_{$tag}.pid";
    $errLog = "{$workDir}/fpm_{$tag}.log";

    @unlink($sock);
    @unlink($pidFile);

    $confBody = <<<CONF
[global]
pid = {$pidFile}
error_log = {$errLog}
daemonize = no

[www]
listen = {$sock}
listen.backlog = 511
pm = static
pm.max_children = {$workers}
clear_env = no
CONF;
    file_put_contents($conf, $confBody);

    // Do NOT pass -n so Laravel gets pdo_sqlite, mbstring, tokenizer, opcache, etc.
    $argv = [
        $fpmBin,
        '-F',
        '-y', $conf,
        '-d', 'opcache.enable=1',
        '-d', 'opcache.validate_timestamps=0',
        '-d', 'opcache.memory_consumption=128',
        '-d', 'opcache.interned_strings_buffer=16',
        '-d', 'opcache.max_accelerated_files=10000',
    ];
    foreach ($iniArgs as $a) {
        $argv[] = $a;
    }

    $proc = proc_open($argv, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException("Failed to start php-fpm");
    }
    $status = proc_get_status($proc);
    $handle = registerProcess([
        'proc' => $proc,
        'pipes' => $pipes,
        'pid' => (int) $status['pid'],
        'conf' => $conf,
        'sock' => $sock,
        'err_log' => $errLog,
    ]);
    if (!waitForUnixSocketReady($sock, 5000)) {
        $log = is_file($errLog) ? (string) file_get_contents($errLog) : '';
        stream_set_blocking($pipes[2], false);
        $stderr = (string) stream_get_contents($pipes[2]);
        stopProcess($handle, 9);
        throw new RuntimeException("php-fpm socket did not become ready: {$sock}\n{$log}\n{$stderr}");
    }
    return $handle;
}

/**
 * @return array{ok: int, err: int, total_ms: float, rps: float, med_ms: float, p95_ms: float, p99_ms: float}
 */
function runExactRoute(
    string $loadBin,
    string $fpmSock,
    string $scriptPath,
    string $exactUri,
    string $expect,
    int $requests,
    int $concurrency,
    int $warmup = 0
): array {
    $cmd = sprintf(
        '%s --fpm-socket %s --script %s --exact-uri %s --expect %s --requests %d --warmup %d --concurrency %d 2>&1',
        escapeshellarg($loadBin),
        escapeshellarg($fpmSock),
        escapeshellarg($scriptPath),
        escapeshellarg($exactUri),
        escapeshellarg($expect),
        $requests,
        $warmup,
        $concurrency
    );
    $out = [];
    exec($cmd, $out, $rc);
    $joined = implode("\n", $out);
    if ($rc !== 0) {
        throw new RuntimeException("fpm_load failed (rc={$rc}) on {$exactUri}:\n{$joined}");
    }
    if (!preg_match(
        '/OK=(\d+)\s+ERR=(\d+)\s+TOTAL_MS=([\d.]+)\s+RPS=([\d.]+)\s+MED_MS=([\d.]+)\s+P95_MS=([\d.]+)\s+P99_MS=([\d.]+)/',
        $joined,
        $m
    )) {
        throw new RuntimeException("Unexpected fpm_load output:\n{$joined}");
    }
    $res = [
        'ok' => (int) $m[1],
        'err' => (int) $m[2],
        'total_ms' => (float) $m[3],
        'rps' => (float) $m[4],
        'med_ms' => (float) $m[5],
        'p95_ms' => (float) $m[6],
        'p99_ms' => (float) $m[7],
    ];
    if ($res['err'] !== 0 || $res['ok'] !== $requests) {
        throw new RuntimeException(
            "Load errors on {$exactUri}: ok={$res['ok']}/{$requests}, err={$res['err']}"
        );
    }
    return $res;
}

function httpGetJson(int $port, string $path): array {
    $ctx = stream_context_create(['http' => ['timeout' => 5, 'ignore_errors' => true]]);
    $body = @file_get_contents("http://127.0.0.1:{$port}{$path}", false, $ctx);
    if ($body === false) {
        throw new RuntimeException("HTTP GET failed: {$path}");
    }
    $decoded = json_decode($body, true);
    if (!is_array($decoded)) {
        throw new RuntimeException("Invalid JSON from {$path}: " . substr($body, 0, 300));
    }
    return $decoded;
}

function median(array $vals): float {
    sort($vals);
    $n = count($vals);
    if ($n === 0) {
        return 0.0;
    }
    $mid = intdiv($n, 2);
    return ($n % 2 === 1) ? (float) $vals[$mid] : ((float) $vals[$mid - 1] + (float) $vals[$mid]) / 2.0;
}

function fpmWorkersPeakRssKb(int $masterPid): int {
    // Sum VmRSS of master + child php-fpm processes.
    $pids = [$masterPid];
    $children = trim((string) shell_exec(sprintf('pgrep -P %d 2>/dev/null', $masterPid)));
    if ($children !== '') {
        foreach (preg_split('/\s+/', $children) ?: [] as $cp) {
            if (ctype_digit($cp)) {
                $pids[] = (int) $cp;
            }
        }
    }
    $totalKb = 0;
    foreach ($pids as $pid) {
        $statusFile = "/proc/{$pid}/status";
        if (is_readable($statusFile)) {
            $txt = (string) file_get_contents($statusFile);
            if (preg_match('/^VmRSS:\s+(\d+)\s+kB$/m', $txt, $m)) {
                $totalKb += (int) $m[1];
            }
        }
    }
    return $totalKb;
}

function verifyLaravelMode(
    string $modeName,
    string $tagName,
    array $extraIni,
    bool $expectCompleteAndBalanced,
    int $workers,
    string $workDir,
    string $fpmBin,
    string $extPath,
    string $daemonBin,
    string $loadBin,
    string $scriptPath
): void {
    echo "\n=== Laravel 13 Trace Verification ({$tagName}, {$workers} workers) ===\n";
    $sock = "{$workDir}/daemon_{$tagName}.sock";
    $db = "{$workDir}/traces_{$tagName}.sqlite";
    $httpPort = pickFreePort();
    @unlink($sock);
    @unlink($db);

    $daemon = startDaemon($daemonBin, $sock, $db, $httpPort);
    $ini = array_merge([
        '-d', "extension={$extPath}",
        '-d', 'inspector.enabled=1',
        '-d', "inspector.mode={$modeName}",
        '-d', "inspector.socket={$sock}",
    ], $extraIni);
    $fpm = startLaravelFpm($fpmBin, $workDir, "verify_{$tagName}", $workers, $ini);

    $routes = [
        ['/ping', '"route":"ping"'],
        ['/posts-n1', '"mode":"n1"'],
        ['/posts-eager', '"mode":"eager"'],
        ['/posts-blade', 'Inspector Lab Posts'],
        ['/posts-blade-n1', 'Inspector Lab Posts'],
        ['/posts-error', '"handled":true'],
    ];

    // Send 1 warmup request to /ping so OPcache compiles Laravel core, then record our 6 routes.
    runExactRoute($loadBin, $fpm['sock'], $scriptPath, '/ping', '"route":"ping"', 1, 1, 0);
    waitForTraceCount($db, 1, 5000);

    foreach ($routes as [$uri, $expect]) {
        runExactRoute($loadBin, $fpm['sock'], $scriptPath, $uri, $expect, 1, 1, 0);
    }

    $expectedCount = 1 + count($routes);
    $got = waitForTraceCount($db, $expectedCount, 5000);
    echo "Traces stored: {$got}/{$expectedCount}\n";
    if ($got !== $expectedCount) {
        throw new RuntimeException("Expected {$expectedCount} traces, got {$got}");
    }

    $list = httpGetJson($httpPort, '/api/traces?limit=20');
    $byUri = [];
    foreach ($list['traces'] as $row) {
        // Traces are ordered newest first; first seen for each URI is the post-warmup trace.
        if (!isset($byUri[$row['uri']])) {
            $byUri[$row['uri']] = $row;
        }
    }

    $detailsByUri = [];
    foreach ($routes as [$uri, $_]) {
        if (!isset($byUri[$uri])) {
            throw new RuntimeException("Missing trace for {$uri}");
        }
        $summary = $byUri[$uri];
        $detail = httpGetJson($httpPort, '/api/traces/' . $summary['id']);
        $analysis = $detail['analysis'] ?? [];
        $sqlGroups = $detail['query_groups'] ?? [];
        $hotspots = $detail['hotspots'] ?? [];

        printf(
            "  %-16s id=%d dur=%6.2fms events=%6d syms=%4d queries=%2d n+1=%d q_err=%d balanced=%s incomplete=%s\n",
            $uri,
            $summary['id'],
            ($summary['duration_ns'] ?? 0) / 1e6,
            $summary['event_count'] ?? 0,
            $summary['symbol_count'] ?? 0,
            $summary['query_count'] ?? 0,
            $summary['n_plus_one_count'] ?? 0,
            $summary['query_errors'] ?? 0,
            ($analysis['balanced'] ?? false) ? 'yes' : 'NO',
            ($summary['incomplete'] ?? false) ? 'YES' : 'no'
        );

        foreach ($sqlGroups as $g) {
            printf(
                "      SQL [%dx%s%s] dur=%.2fms origin=%s:%d (%s) :: %s\n",
                $g['count'],
                !empty($g['is_n_plus_one']) ? ' N+1' : '',
                !empty($g['error_count']) ? ' ERR=' . $g['error_count'] : '',
                ($g['total_ns'] ?? 0) / 1e6,
                $g['origin_file'] ?: '(none)',
                $g['origin_line'] ?? 0,
                $g['origin_func'] ?: '(none)',
                substr($g['fingerprint'] ?? '', 0, 90)
            );
        }

        // Print top 3 hotspots to inspect symbol names / file paths in real Laravel
        $topN = array_slice($hotspots, 0, 3);
        foreach ($topN as $h) {
            printf(
                "      HOTSPOT self=%6.2fms wall=%6.2fms calls=%4d %s [%s]\n",
                ($h['observed_self_ns'] ?? 0) / 1e6,
                ($h['wall_ns'] ?? 0) / 1e6,
                $h['call_count'] ?? 0,
                $h['name'] ?? '?',
                $h['filename'] ?? ''
            );
        }
        if ($expectCompleteAndBalanced) {
            if (!($analysis['balanced'] ?? false)) {
                throw new RuntimeException("Expected balanced trace on {$uri} in {$tagName}");
            }
            if (!empty($summary['incomplete'])) {
                throw new RuntimeException("Expected complete trace on {$uri} in {$tagName}");
            }
        } elseif ($tagName === 'deep_64k') {
            if (empty($summary['incomplete']) || ($summary['dropped_events'] ?? 0) <= 0) {
                throw new RuntimeException("Expected truncated/incomplete trace on {$uri} in {$tagName}");
            }
        }
        $detailsByUri[$uri] = $detail;
    }

    // Compare /posts-n1 vs /posts-eager via live /api/compare API
    $n1Id = $byUri['/posts-n1']['id'];
    $eagerId = $byUri['/posts-eager']['id'];
    $cmp = httpGetJson($httpPort, "/api/compare?base={$n1Id}&target={$eagerId}");
    $deltas = $cmp['deltas'] ?? [];
    $counts = $cmp['counts'] ?? [];
    printf(
        "  COMPARE /posts-n1 (#%d) -> /posts-eager (#%d): delta_queries=%d fixed_n+1=%d new_n+1=%d base_dur=%.2fms target_dur=%.2fms\n",
        $n1Id,
        $eagerId,
        $deltas['total_queries'] ?? 0,
        $counts['fixed_n_plus_one'] ?? 0,
        $counts['new_n_plus_one'] ?? 0,
        ($cmp['base']['duration_ns'] ?? 0) / 1e6,
        ($cmp['target']['duration_ns'] ?? 0) / 1e6
    );
    foreach ($cmp['queries'] ?? [] as $sd) {
        $n1Label = !empty($sd['n_plus_one_fixed']) ? 'FIXED' : (!empty($sd['n_plus_one_new']) ? 'NEW' : 'none');
        printf(
            "      SQL_DIFF %-10s base=%d target=%d n+1=%s origin=%s (%s) :: %s\n",
            $sd['status'] ?? '?',
            $sd['base_count'] ?? 0,
            $sd['target_count'] ?? 0,
            $n1Label,
            $sd['origin_func'] ?? '',
            $sd['origin_file'] ?? '',
            substr($sd['fingerprint'] ?? '', 0, 80)
        );
    }

    // Strict assertions for real Laravel 13 correctness
    if (($byUri['/posts-n1']['n_plus_one_count'] ?? 0) !== 1) {
        throw new RuntimeException("Expected 1 N+1 group on /posts-n1 in {$tagName}");
    }
    $n1Found = false;
    foreach ($detailsByUri['/posts-n1']['query_groups'] ?? [] as $g) {
        if (!empty($g['is_n_plus_one']) && ($g['count'] ?? 0) === 15 &&
            str_ends_with((string) ($g['origin_file'] ?? ''), 'InspectorLabController.php') &&
            str_ends_with((string) ($g['origin_func'] ?? ''), '::postsN1')) {
            $n1Found = true;
        }
    }
    if (!$n1Found) {
        throw new RuntimeException("Expected 15x N+1 origin in InspectorLabController::postsN1 ({$tagName})");
    }

    if (($byUri['/posts-blade-n1']['n_plus_one_count'] ?? 0) !== 1) {
        throw new RuntimeException("Expected 1 N+1 group on /posts-blade-n1 in {$tagName}");
    }
    $bladeN1Found = false;
    foreach ($detailsByUri['/posts-blade-n1']['query_groups'] ?? [] as $g) {
        if (!empty($g['is_n_plus_one']) && ($g['count'] ?? 0) === 10 &&
            strpos((string) ($g['origin_file'] ?? ''), 'storage/framework/views/') !== false) {
            $bladeN1Found = true;
        }
    }
    if (!$bladeN1Found) {
        throw new RuntimeException("Expected 10x N+1 origin in compiled Blade view ({$tagName})");
    }

    if (($byUri['/posts-eager']['n_plus_one_count'] ?? 0) !== 0) {
        throw new RuntimeException("Expected 0 N+1 on /posts-eager in {$tagName}");
    }

    if (($byUri['/posts-error']['query_errors'] ?? 0) !== 1) {
        throw new RuntimeException("Expected 1 SQL error on /posts-error in {$tagName}");
    }
    $prepErrFound = false;
    foreach ($detailsByUri['/posts-error']['queries'] ?? [] as $q) {
        if (!empty($q['error']) && ($q['op'] ?? '') === 'prepare' &&
            strpos((string) ($q['sql'] ?? ''), 'missing_inspector_table') !== false &&
            str_ends_with((string) ($q['origin_func'] ?? ''), '::postsError')) {
            $prepErrFound = true;
        }
    }
    if (!$prepErrFound) {
        throw new RuntimeException("Expected failed prepare query with origin postsError on /posts-error ({$tagName})");
    }

    if (($deltas['total_queries'] ?? 0) !== -14 ||
        ($counts['fixed_n_plus_one'] ?? 0) !== 1 ||
        ($counts['new_n_plus_one'] ?? 0) !== 0) {
        throw new RuntimeException(
            "Unexpected /api/compare result in {$tagName}: delta_queries=" . ($deltas['total_queries'] ?? 0)
        );
    }
    echo "  PASS: All Laravel 13 {$tagName} invariants verified!\n";

    // Check FPM error log for any PHP warnings/notices/crashes
    $fpmLog = is_file($fpm['err_log']) ? trim((string) file_get_contents($fpm['err_log'])) : '';
    if ($fpmLog !== '') {
        echo "  FPM log:\n";
        foreach (explode("\n", $fpmLog) as $line) {
            if (strpos($line, 'ready to handle connections') === false &&
                strpos($line, 'fpm is running') === false &&
                strpos($line, 'Terminating') === false &&
                strpos($line, 'exiting, bye-bye') === false) {
                echo "    {$line}\n";
            }
        }
    }

    stopProcess($fpm);
    stopProcess($daemon);
}

function runBenchmarks(
    string $workDir,
    string $fpmBin,
    string $extPath,
    string $daemonBin,
    string $loadBin,
    string $scriptPath,
    int $workers,
    int $rounds,
    int $requestsPerRound,
    int $warmupRequests
): void {
    echo "\n=== Laravel 13 + PHP-FPM + OPcache Overhead Benchmark ===\n";
    echo "Workers: {$workers}, Rounds: {$rounds} (alternating order), Requests/round: {$requestsPerRound}, Warmup: {$warmupRequests}\n";

    $routes = [
        ['/ping', '"route":"ping"'],
        ['/posts-eager', '"mode":"eager"'],
        ['/posts-blade', 'Inspector Lab Posts'],
    ];

    $configs = [
        'vanilla' => ['use_daemon' => false, 'ini' => []],
        'disabled' => ['use_daemon' => false, 'ini' => [
            '-d', "extension={$extPath}",
            '-d', 'inspector.enabled=0',
        ]],
        'always_on' => ['use_daemon' => true, 'ini' => [
            '-d', "extension={$extPath}",
            '-d', 'inspector.enabled=1',
            '-d', 'inspector.mode=always_on',
        ]],
        'deep_64k' => ['use_daemon' => true, 'ini' => [
            '-d', "extension={$extPath}",
            '-d', 'inspector.enabled=1',
            '-d', 'inspector.mode=deep',
        ]],
    ];

    $configNames = array_keys($configs);

    foreach ($routes as [$uri, $expect]) {
        echo "\n--- Route: {$uri} ---\n";
        $samples = [];
        foreach ($configNames as $name) {
            $samples[$name] = [
                'rps' => [],
                'med_ms' => [],
                'p95_ms' => [],
                'rss_kb' => [],
                'events' => [],
                'stored_counts' => [],
                'expected_counts' => [],
                'blob_kb' => [],
                'queries' => [],
            ];
        }

        for ($r = 0; $r < $rounds; $r++) {
            $order = ($r % 2 === 0) ? $configNames : array_reverse($configNames);
            foreach ($order as $name) {
                $cfg = $configs[$name];
                $tag = preg_replace('/[^a-z0-9]/i', '_', "{$uri}_{$name}_r{$r}");
                $daemon = null;
                $db = "{$workDir}/bench_{$tag}.sqlite";
                $sock = "{$workDir}/bench_{$tag}.sock";
                @unlink($db);
                @unlink($sock);

                $ini = $cfg['ini'];
                if ($cfg['use_daemon']) {
                    $daemon = startDaemon($daemonBin, $sock, $db, null);
                    $ini[] = '-d';
                    $ini[] = "inspector.socket={$sock}";
                }

                $fpm = startLaravelFpm($fpmBin, $workDir, $tag, $workers, $ini);
                $res = runExactRoute(
                    $loadBin,
                    $fpm['sock'],
                    $scriptPath,
                    $uri,
                    $expect,
                    $requestsPerRound,
                    $workers,
                    $warmupRequests
                );
                $rssKb = fpmWorkersPeakRssKb($fpm['pid']);
                stopProcess($fpm);

                $samples[$name]['rps'][] = $res['rps'];
                $samples[$name]['med_ms'][] = $res['med_ms'];
                $samples[$name]['p95_ms'][] = $res['p95_ms'];
                $samples[$name]['rss_kb'][] = $rssKb;

                if ($cfg['use_daemon']) {
                    $expectedTraces = $requestsPerRound + $warmupRequests;
                    if ($name === 'always_on') {
                        $stored = waitForTraceCount($db, $expectedTraces, 5000);
                        if ($stored !== $expectedTraces) {
                            throw new RuntimeException(
                                "Trace count mismatch for {$uri} {$name} round {$r}: {$stored}/{$expectedTraces}"
                            );
                        }
                        stopProcess($daemon, 15, 5000);
                    } else {
                        // Allow daemon ingest worker to flush queued multi-MiB deep frames cleanly.
                        usleep(100000);
                        stopProcess($daemon, 15, 25000);
                        $stored = (int) sqliteScalar($db, 'SELECT COUNT(*) FROM traces;');
                    }
                    $avgEvents = (float) sqliteScalar($db, 'SELECT AVG(event_count) FROM traces;');
                    $avgQueries = (float) sqliteScalar($db, 'SELECT AVG(query_count) FROM traces;');
                    $avgBlobKb = (float) sqliteScalar($db, 'SELECT AVG(length(raw_trace)) / 1024.0 FROM traces;');
                    $samples[$name]['events'][] = $avgEvents;
                    $samples[$name]['stored_counts'][] = $stored;
                    $samples[$name]['expected_counts'][] = $expectedTraces;
                    $samples[$name]['blob_kb'][] = $avgBlobKb;
                    $samples[$name]['queries'][] = $avgQueries;
                }
            }
        }

        $baseRps = median($samples['vanilla']['rps']);

        printf(
            "%-10s | %8s | %15s | %8s | %7s | %7s | %7s | %7s | %7s | %17s | %4s\n",
            'Config', 'Med RPS', 'RPS Range', 'RPS Diff', 'Med ms', 'p95 ms', 'SumRSS', 'Events', 'Blob KB', 'Stored (min/rnd)', 'SQL'
        );
        echo str_repeat('-', 128) . "\n";

        foreach ($configNames as $name) {
            $rpsList = $samples[$name]['rps'];
            $rps = median($rpsList);
            $rpsMin = min($rpsList);
            $rpsMax = max($rpsList);
            $med = median($samples[$name]['med_ms']);
            $p95 = median($samples[$name]['p95_ms']);
            $rssMb = median($samples[$name]['rss_kb']) / 1024.0;
            $diffPct = $baseRps > 0 ? (($rps - $baseRps) / $baseRps) * 100.0 : 0.0;
            $evStr = empty($samples[$name]['events']) ? '-' : sprintf('%.0f', median($samples[$name]['events']));
            $blobStr = empty($samples[$name]['blob_kb']) ? '-' : sprintf('%.1f', median($samples[$name]['blob_kb']));
            if (empty($samples[$name]['stored_counts'])) {
                $stStr = '-';
            } else {
                $totStored = array_sum($samples[$name]['stored_counts']);
                $totExpected = array_sum($samples[$name]['expected_counts']);
                $minRound = min($samples[$name]['stored_counts']);
                $stStr = sprintf('%d/%d (%d)', $totStored, $totExpected, $minRound);
            }
            $qStr = empty($samples[$name]['queries']) ? '-' : sprintf('%.1f', median($samples[$name]['queries']));
            printf(
                "%-10s | %8.1f | %6.1f - %6.1f | %+7.2f%% | %7.2f | %7.2f | %6.1fM | %7s | %7s | %17s | %4s\n",
                $name,
                $rps,
                $rpsMin,
                $rpsMax,
                $diffPct,
                $med,
                $p95,
                $rssMb,
                $evStr,
                $blobStr,
                $stStr,
                $qStr
            );
        }
    }
}

try {
    if ($mode === 'verify' || $mode === 'all') {
        verifyLaravelMode('always_on', 'always_on', [], true, $workers, $workDir, $fpmBin, $extPath, $daemonBin, $loadBin, $scriptPath);
        verifyLaravelMode('deep', 'deep_64k', [], false, $workers, $workDir, $fpmBin, $extPath, $daemonBin, $loadBin, $scriptPath);
        verifyLaravelMode('deep', 'deep_256k', ['-d', 'inspector.buffer_capacity=262144'], true, $workers, $workDir, $fpmBin, $extPath, $daemonBin, $loadBin, $scriptPath);
    }
    if ($mode === 'bench' || $mode === 'all') {
        runBenchmarks(
            $workDir,
            $fpmBin,
            $extPath,
            $daemonBin,
            $loadBin,
            $scriptPath,
            $workers,
            $rounds,
            $requestsPerRound,
            $warmupRequests
        );
    }
} finally {
    stopAllProcesses();
    cleanPath($workDir);
}
