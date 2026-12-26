<?php

// CK07: Multi-worker PHP-FPM + OPcache verification and benchmark suite.
// Runs:
//   1. Trace integrity test (8 workers, 200 concurrent requests -> SQLite count & distinct URIs/PIDs)
//   2. Backpressure fault-injection tests (daemon dead, daemon SIGSTOP frozen, mid-traffic restart)
//   3. Multi-worker throughput & latency benchmarks (1, 4, 8, 16 workers + OPcache)

declare(strict_types=1);

$root = realpath(__DIR__ . '/..');
$phpMinor = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
$fpmBin = getenv('PHP_FPM_BIN') ?: '';
if ($fpmBin === '') {
    foreach (["/usr/sbin/php-fpm{$phpMinor}", "/usr/local/sbin/php-fpm", '/usr/sbin/php-fpm'] as $cand) {
        if (is_file($cand)) {
            $fpmBin = $cand;
            break;
        }
    }
    if ($fpmBin === '') {
        $fpmBin = "/usr/sbin/php-fpm{$phpMinor}";
    }
}
$extPath = getenv('INSPECTOR_EXT') ?: ($root . '/ext/modules/inspector.so');
$daemonBin = $root . '/build/daemon/inspectord';
$loadBin = $root . '/build/benchmarks/inspector_fpm_load';
$scriptPath = __DIR__ . '/workloads/fpm_app.php';
$extDir = ini_get('extension_dir') ?: '';
$opcachePath = ($extDir !== '' && is_file($extDir . '/opcache.so')) ? ($extDir . '/opcache.so') : '';

foreach ([$fpmBin, $extPath, $daemonBin, $loadBin, $scriptPath] as $reqFile) {
    if (!is_file($reqFile)) {
        fwrite(STDERR, "Required file missing: {$reqFile}\nRun `make all` first.\n");
        exit(1);
    }
}

$mode = $argv[1] ?? 'all'; // 'verify', 'bench', or 'all'

$workDir = sys_get_temp_dir() . '/inspector_ck07_' . getmypid();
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

/**
 * @return array{proc: resource, pipes: array<int, resource>, pid: int}
 */
function startDaemon(string $daemonBin, string $sock, string $db): array {
    // Use array argv to bypass /bin/sh so PID and signals target inspectord directly.
    $argv = [$daemonBin, '--socket', $sock, '--db', $db, '--no-http', '--quiet'];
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
    return $handle;
}

function stopProcess(array $handle, int $sig = 15): void {
    global $activeProcesses;
    if (isset($handle['key'])) {
        unset($activeProcesses[$handle['key']]);
    }
    if (!isset($handle['proc']) || !is_resource($handle['proc'])) {
        return;
    }

    // Wake process first in case it was stopped with SIGSTOP before sending SIGTERM.
    if (!empty($handle['pid'])) {
        @shell_exec(sprintf('kill -CONT %d 2>/dev/null', (int) $handle['pid']));
    }
    proc_terminate($handle['proc'], $sig);
    $deadline = hrtime(true) + 3_000_000_000;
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

/**
 * @return array{proc: resource, pipes: array<int, resource>, pid: int, conf: string, sock: string}
 */
function startFpm(
    string $fpmBin,
    string $workDir,
    string $tag,
    int $workers,
    string $opcachePath,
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

    $argv = [
        $fpmBin,
        '-n',
        '-F',
        '-y', $conf,
    ];
    if ($opcachePath !== '' && is_file($opcachePath)) {
        $argv[] = '-d';
        $argv[] = "zend_extension={$opcachePath}";
    }
    $argv = array_merge($argv, [
        '-d', 'opcache.enable=1',
        '-d', 'opcache.validate_timestamps=0',
        '-d', 'opcache.memory_consumption=64',
    ]);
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
    ]);
    if (!waitForUnixSocketReady($sock, 5000)) {
        $log = is_file($errLog) ? (string) file_get_contents($errLog) : '';
        stopProcess($handle, 9);
        throw new RuntimeException("php-fpm socket did not become ready: {$sock}\n{$log}");
    }
    return $handle;
}

/**
 * @return array{ok: int, err: int, total_ms: float, rps: float, med_ms: float, p95_ms: float, p99_ms: float}
 */
function runLoad(
    string $loadBin,
    string $fpmSock,
    string $scriptPath,
    int $requests,
    int $concurrency,
    int $warmup = 0,
    string $uriPrefix = '/req'
): array {
    $cmd = sprintf(
        '%s --fpm-socket %s --script %s --requests %d --warmup %d --concurrency %d --uri-prefix %s --expect OK 2>&1',
        escapeshellarg($loadBin),
        escapeshellarg($fpmSock),
        escapeshellarg($scriptPath),
        $requests,
        $warmup,
        $concurrency,
        escapeshellarg($uriPrefix)
    );
    $out = [];
    exec($cmd, $out, $rc);
    $joined = implode("\n", $out);
    if ($rc !== 0) {
        throw new RuntimeException("fpm_load exited with rc={$rc}:\n{$joined}");
    }
    if (!preg_match(
        '/OK=(\d+)\s+ERR=(\d+)\s+TOTAL_MS=([\d.]+)\s+RPS=([\d.]+)\s+MED_MS=([\d.]+)\s+P95_MS=([\d.]+)\s+P99_MS=([\d.]+)/',
        $joined,
        $m
    )) {
        throw new RuntimeException("Unexpected fpm_load output (rc={$rc}):\n{$joined}");
    }
    $ok = (int) $m[1];
    $err = (int) $m[2];
    if ($err !== 0 || $ok !== $requests) {
        throw new RuntimeException(
            "Load run failed integrity check (expected ok={$requests}, err=0; got ok={$ok}, err={$err}):\n{$joined}"
        );
    }
    return [
        'ok'       => $ok,
        'err'      => $err,
        'total_ms' => (float) $m[3],
        'rps'      => (float) $m[4],
        'med_ms'   => (float) $m[5],
        'p95_ms'   => (float) $m[6],
        'p99_ms'   => (float) $m[7],
    ];
}

function percentileVal(array $vals, float $p): float {
    sort($vals);
    $n = count($vals);
    if ($n === 0) {
        return 0.0;
    }
    $idx = ($p / 100.0) * ($n - 1);
    $lo = (int) floor($idx);
    $hi = (int) ceil($idx);
    if ($lo === $hi) {
        return $vals[$lo];
    }
    return $vals[$lo] + ($vals[$hi] - $vals[$lo]) * ($idx - $lo);
}

function assertTrue(bool $cond, string $msg): void {
    if (!$cond) {
        throw new RuntimeException("Assertion failed: {$msg}");
    }
    echo "PASS: {$msg}\n";
}

try {
    if ($mode === 'verify' || $mode === 'all') {
        echo "=== CK07 Part 1: Multi-worker PHP-FPM + OPcache Trace Integrity ===\n";
        $inspSock = "{$workDir}/integrity.sock";
        $db = "{$workDir}/integrity.db";

        $daemon = startDaemon($daemonBin, $inspSock, $db);
        $fpm = startFpm($fpmBin, $workDir, 'integrity', 8, $opcachePath, [
            '-d', "extension={$extPath}",
            '-d', 'inspector.enabled=1',
            '-d', 'inspector.mode=always_on',
            '-d', "inspector.socket={$inspSock}",
            '-d', 'inspector.socket_timeout_ms=50',
        ]);

        // Warmup OPcache on workers with distinct prefix, then clear or count by prefix.
        $res = runLoad($loadBin, $fpm['sock'], $scriptPath, 200, 8, 16, '/integrity');
        $ingested = waitForTraceCount($db, 216, 5000);

        $intTotal = (int) sqliteScalar($db, "SELECT COUNT(*) FROM traces WHERE uri LIKE '/integrity/%';");
        $intDistinct = (int) sqliteScalar($db, "SELECT COUNT(DISTINCT uri) FROM traces WHERE uri LIKE '/integrity/%';");
        $distinctPids = (int) sqliteScalar($db, "SELECT COUNT(DISTINCT pid) FROM traces WHERE uri LIKE '/integrity/%';");
        $incompleteCnt = (int) sqliteScalar($db, "SELECT SUM(incomplete) FROM traces WHERE uri LIKE '/integrity/%';");
        $unbalancedCnt = (int) sqliteScalar($db, "SELECT COUNT(*) FROM traces WHERE uri LIKE '/integrity/%' AND balanced = 0;");

        stopProcess($fpm);
        stopProcess($daemon);

        assertTrue($res['ok'] === 200 && $res['err'] === 0, "FPM served 200/200 concurrent requests (8 workers)");
        assertTrue($intTotal === 200, "SQLite trace count matches requests ({$intTotal}/200, total ingested={$ingested})");
        assertTrue($intDistinct === 200, "Zero duplicate or lost URIs ({$intDistinct}/200 distinct)");
        assertTrue($distinctPids >= 2, "Multiple distinct FPM worker PIDs observed ({$distinctPids} PIDs)");
        assertTrue($incompleteCnt === 0 && $unbalancedCnt === 0, "All 200 traces complete and balanced");

        echo "\n=== CK07 Part 2: Backpressure (Dead, Frozen SIGSTOP, Mid-Traffic Restart) ===\n";
        $bpSock = "{$workDir}/backpressure.sock";
        $bpDb = "{$workDir}/backpressure.db";

        $fpmBp = startFpm($fpmBin, $workDir, 'bp', 4, $opcachePath, [
            '-d', "extension={$extPath}",
            '-d', 'inspector.enabled=1',
            '-d', 'inspector.mode=always_on',
            '-d', "inspector.socket={$bpSock}",
            '-d', 'inspector.socket_timeout_ms=10',
        ]);

        // 2a. Daemon dead (socket does not exist).
        $deadRes = runLoad($loadBin, $fpmBp['sock'], $scriptPath, 100, 4, 8, '/bp-dead');
        assertTrue($deadRes['ok'] === 100 && $deadRes['err'] === 0,
            sprintf("Daemon dead: 100/100 requests OK (med=%.2fms, p95=%.2fms)", $deadRes['med_ms'], $deadRes['p95_ms']));

        // 2b. Daemon frozen with SIGSTOP: send 600 requests (> listen(512) backlog)
        // so accept queue genuinely overflows and triggers non-blocking fail-open.
        $bpDaemon = startDaemon($daemonBin, $bpSock, $bpDb);
        shell_exec(sprintf('kill -STOP %d', $bpDaemon['pid']));
        $frozenRes = runLoad($loadBin, $fpmBp['sock'], $scriptPath, 600, 4, 0, '/bp-frozen');
        shell_exec(sprintf('kill -CONT %d', $bpDaemon['pid']));
        assertTrue($frozenRes['ok'] === 600 && $frozenRes['err'] === 0,
            sprintf("Daemon frozen (SIGSTOP, backlog overflow): 600/600 requests OK without hang (med=%.2fms, p99=%.2fms)", $frozenRes['med_ms'], $frozenRes['p99_ms']));

        stopProcess($bpDaemon);
        @unlink($bpDb);
        @unlink($bpDb . '-wal');
        @unlink($bpDb . '-shm');

        // 2c. Restart mid-traffic: phase1 (online) -> phase2 (daemon killed) -> phase3 (restarted).
        $bpDaemon1 = startDaemon($daemonBin, $bpSock, $bpDb);
        $p1 = runLoad($loadBin, $fpmBp['sock'], $scriptPath, 50, 4, 0, '/phase1');
        $c1 = waitForTraceCount($bpDb, 50, 3000);
        stopProcess($bpDaemon1);

        $p2 = runLoad($loadBin, $fpmBp['sock'], $scriptPath, 50, 4, 0, '/phase2');

        $bpDaemon2 = startDaemon($daemonBin, $bpSock, $bpDb);
        $p3 = runLoad($loadBin, $fpmBp['sock'], $scriptPath, 50, 4, 0, '/phase3');
        $c3 = waitForTraceCount($bpDb, 100, 3000);

        $phase1Cnt = (int) sqliteScalar($bpDb, "SELECT COUNT(*) FROM traces WHERE uri LIKE '/phase1/%';");
        $phase2Cnt = (int) sqliteScalar($bpDb, "SELECT COUNT(*) FROM traces WHERE uri LIKE '/phase2/%';");
        $phase3Cnt = (int) sqliteScalar($bpDb, "SELECT COUNT(*) FROM traces WHERE uri LIKE '/phase3/%';");

        stopProcess($fpmBp);
        stopProcess($bpDaemon2);

        assertTrue(
            $p1['ok'] === 50 && $p2['ok'] === 50 && $p3['ok'] === 50 &&
            $p1['err'] === 0 && $p2['err'] === 0 && $p3['err'] === 0,
            "Mid-traffic restart: 150/150 HTTP requests OK across online/down/restarted phases"
        );
        assertTrue(
            $phase1Cnt === 50 && $phase2Cnt === 0 && $phase3Cnt === 50,
            "Mid-traffic restart recovery: phase1={$phase1Cnt}/50, phase2(down)={$phase2Cnt}/0, phase3(recovered)={$phase3Cnt}/50 (total={$c3})"
        );
    }

    if ($mode === 'bench' || $mode === 'all') {
        $rounds = max(1, (int) (getenv('FPM_ROUNDS') ?: 5));
        echo "\n=== CK07 Part 3: Multi-worker PHP-FPM + OPcache Benchmark (1, 4, 8, 16 workers, rounds={$rounds}, alternating order) ===\n";
        printf(
            "%-8s %-18s %9s %15s %9s %8s %8s %8s %11s\n",
            'Workers',
            'Config',
            'MedReq/s',
            'Min..Max',
            'Overhead',
            'Med(ms)',
            'P95(ms)',
            'P99(ms)',
            'Traces'
        );
        echo str_repeat('-', 104) . "\n";

        $workerCounts = [1, 4, 8, 16];
        $benchConfigs = [
            'vanilla' => ['ext' => false, 'enabled' => false, 'daemon' => false],
            'ext_disabled' => ['ext' => true, 'enabled' => false, 'daemon' => false],
            'always_on+daemon' => ['ext' => true, 'enabled' => true, 'daemon' => true],
        ];
        $configNames = array_keys($benchConfigs);

        foreach ($workerCounts as $workers) {
            $requests = max(200, $workers * 40);
            $warmup = max(20, $workers * 4);

            $rpsSamples = [];
            $medSamples = [];
            $p95Samples = [];
            $p99Samples = [];
            $traceTotals = [];
            $expectedTraceTotals = [];
            foreach ($configNames as $cName) {
                $rpsSamples[$cName] = [];
                $medSamples[$cName] = [];
                $p95Samples[$cName] = [];
                $p99Samples[$cName] = [];
                $traceTotals[$cName] = 0;
                $expectedTraceTotals[$cName] = 0;
            }

            for ($round = 0; $round < $rounds; $round++) {
                $order = ($round % 2 === 1) ? array_reverse($configNames) : $configNames;
                foreach ($order as $cName) {
                    $cfg = $benchConfigs[$cName];
                    $tag = "w{$workers}_r{$round}_{$cName}";
                    $sock = "{$workDir}/insp_{$tag}.sock";
                    $db = "{$workDir}/insp_{$tag}.db";
                    @unlink($sock);
                    @unlink($sock . '.lock');
                    @unlink($db);
                    @unlink($db . '-wal');
                    @unlink($db . '-shm');

                    $daemon = null;
                    if ($cfg['daemon']) {
                        $daemon = startDaemon($daemonBin, $sock, $db);
                    }

                    $iniArgs = [];
                    if ($cfg['ext']) {
                        $iniArgs[] = '-d';
                        $iniArgs[] = "extension={$extPath}";
                        $iniArgs[] = '-d';
                        $iniArgs[] = 'inspector.enabled=' . ($cfg['enabled'] ? '1' : '0');
                        $iniArgs[] = '-d';
                        $iniArgs[] = 'inspector.mode=always_on';
                        $iniArgs[] = '-d';
                        $iniArgs[] = 'inspector.buffer_capacity=65536';
                        $iniArgs[] = '-d';
                        $iniArgs[] = "inspector.socket={$sock}";
                        $iniArgs[] = '-d';
                        $iniArgs[] = 'inspector.socket_timeout_ms=20';
                    }

                    $fpm = startFpm($fpmBin, $workDir, $tag, $workers, $opcachePath, $iniArgs);
                    $prefix = "/w{$workers}_r{$round}";
                    $res = runLoad($loadBin, $fpm['sock'], $scriptPath, $requests, $workers, $warmup, $prefix);

                    $traceCnt = 0;
                    if ($daemon !== null) {
                        waitForTraceCount($db, $requests + $warmup, 5000);
                        $traceCnt = (int) sqliteScalar(
                            $db,
                            sprintf("SELECT COUNT(*) FROM traces WHERE uri LIKE '%s/%%';", $prefix)
                        );
                        $expectedTraceTotals[$cName] += $requests;
                        if ($traceCnt !== $requests) {
                            stopProcess($fpm);
                            stopProcess($daemon);
                            throw new RuntimeException(
                                "Trace integrity failure in {$tag}: expected {$requests} traces, got {$traceCnt}"
                            );
                        }
                    }

                    stopProcess($fpm);
                    if ($daemon !== null) {
                        stopProcess($daemon);
                    }

                    // Clean per-round temp files immediately to keep /tmp tidy.
                    @unlink($sock);
                    @unlink($sock . '.lock');
                    @unlink($db);
                    @unlink($db . '-wal');
                    @unlink($db . '-shm');
                    @unlink($fpm['sock']);
                    @unlink($fpm['conf']);

                    $rpsSamples[$cName][] = $res['rps'];
                    $medSamples[$cName][] = $res['med_ms'];
                    $p95Samples[$cName][] = $res['p95_ms'];
                    $p99Samples[$cName][] = $res['p99_ms'];
                    $traceTotals[$cName] += $traceCnt;
                }
            }

            $baseRps = percentileVal($rpsSamples['vanilla'], 50.0);
            foreach ($configNames as $cName) {
                $medRps = percentileVal($rpsSamples[$cName], 50.0);
                $minRps = min($rpsSamples[$cName]);
                $maxRps = max($rpsSamples[$cName]);
                $medMs = percentileVal($medSamples[$cName], 50.0);
                $p95Ms = percentileVal($p95Samples[$cName], 50.0);
                $p99Ms = percentileVal($p99Samples[$cName], 50.0);
                $ovh = ($cName === 'vanilla')
                    ? 'baseline'
                    : sprintf('%+.1f%%', (($baseRps - $medRps) / $baseRps) * 100.0);
                $range = sprintf('%.0f..%.0f', $minRps, $maxRps);
                $traceStr = sprintf('%d/%d', $traceTotals[$cName], $expectedTraceTotals[$cName]);

                printf(
                    "%-8d %-18s %9.1f %15s %9s %8.2f %8.2f %8.2f %11s\n",
                    $workers,
                    $cName,
                    $medRps,
                    $range,
                    $ovh,
                    $medMs,
                    $p95Ms,
                    $p99Ms,
                    $traceStr
                );
            }
            echo str_repeat('-', 104) . "\n";
        }
    }
} finally {
    stopAllProcesses();
    cleanPath($workDir);
}
