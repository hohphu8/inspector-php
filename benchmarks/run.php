<?php

// CK05 benchmark harness comparing 6 configurations across PHP workloads.
// Alternates forward/reverse configuration order each round to cancel thermal drift.
// Reports median, p95, throughput (req/s), peak RSS (MiB), events, and dropped events.

declare(strict_types=1);

$root = realpath(__DIR__ . '/..');
$php = getenv('PHP_BIN') ?: 'php8.4';
$ext = $root . '/ext/modules/inspector.so';
$warmup = (int) (getenv('BENCH_WARMUP') ?: 2);
$runs = (int) (getenv('BENCH_RUNS') ?: 9);
$timeBin = is_executable('/usr/bin/time') ? '/usr/bin/time' : null;

if (!is_file($ext)) {
    fwrite(STDERR, "Extension not built: {$ext}\nRun `make all` first.\n");
    exit(1);
}

$traceDir = sys_get_temp_dir() . '/inspector_bench_' . getmypid();
$opcacheDir = sys_get_temp_dir() . '/inspector_opcache_' . getmypid();
@mkdir($traceDir, 0777, true);
@mkdir($opcacheDir, 0777, true);

$workloads = [
    'app_with_vendor' => [
        'script' => __DIR__ . '/workloads/app_with_vendor.php',
        'reqs'   => 100,
    ],
    'procedural_hooks' => [
        'script' => __DIR__ . '/workloads/procedural_hooks.php',
        'reqs'   => 50,
    ],
    'tight_calls' => [
        'script' => __DIR__ . '/workloads/tight_calls.php',
        'reqs'   => 1,
    ],
    'fiber_churn' => [
        'script' => __DIR__ . '/workloads/fiber_churn.php',
        'reqs'   => 1,
    ],
];

// always_on uses the real default 65,536 event buffer; socket disabled during isolated overhead tests.
$configs = [
    'vanilla' => [
        'args' => ['-n'],
        'cleanup' => false,
    ],
    'ext_disabled' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=0', '-d', 'inspector.socket='],
        'cleanup' => false,
    ],
    'observer_only' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=observer_only', '-d', 'inspector.socket='],
        'cleanup' => false,
    ],
    'always_on' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=always_on', '-d', 'inspector.buffer_capacity=65536', '-d', 'inspector.socket='],
        'cleanup' => false,
    ],
    'deep' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=deep', '-d', 'inspector.buffer_capacity=65536', '-d', 'inspector.socket='],
        'cleanup' => false,
    ],
    'deep_dump' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=deep', '-d', 'inspector.buffer_capacity=65536', '-d', 'inspector.socket=', '-d', "inspector.trace_dir={$traceDir}"],
        'cleanup' => true,
    ],
];

function cleanDir(string $dir): void {
    foreach (glob($dir . '/*') ?: [] as $f) {
        if (is_dir($f)) {
            cleanDir($f);
            @rmdir($f);
        } else {
            @unlink($f);
        }
    }
}

/**
 * @return array{wall_ms: float, exec_ms: float, rss_kb: int, events: int, dropped: int, syms: int}
 */
function runOnce(?string $timeBin, string $php, array $args, string $script): array {
    $cmdParts = [];
    if ($timeBin !== null) {
        $cmdParts[] = escapeshellarg($timeBin);
        $cmdParts[] = '-f';
        $cmdParts[] = escapeshellarg('MAXRSS_KB=%M');
    }
    $cmdParts[] = escapeshellarg($php);
    foreach ($args as $a) {
        $cmdParts[] = escapeshellarg($a);
    }
    $cmdParts[] = escapeshellarg($script);
    $cmd = implode(' ', $cmdParts) . ' 2>&1';

    $out = [];
    $t0 = hrtime(true);
    exec($cmd, $out, $rc);
    $t1 = hrtime(true);

    if ($rc !== 0) {
        fwrite(STDERR, "Command failed (rc={$rc}): {$cmd}\n" . implode("\n", $out) . "\n");
        exit(1);
    }

    $wallMs = ($t1 - $t0) / 1_000_000.0;
    $execMs = $wallMs;
    $rssKb = 0;
    $events = 0;
    $dropped = 0;
    $syms = 0;

    foreach ($out as $line) {
        if (str_starts_with($line, 'EXEC_MS=')) {
            $execMs = (float) substr($line, 8);
        } elseif (str_starts_with($line, 'MAXRSS_KB=')) {
            $rssKb = (int) substr($line, 10);
        } elseif (preg_match('/^INSP_EVENTS=(\d+)\s+INSP_DROPPED=(\d+)\s+INSP_SYMS=(\d+)$/', $line, $m)) {
            $events = (int) $m[1];
            $dropped = (int) $m[2];
            $syms = (int) $m[3];
        }
    }

    return [
        'wall_ms' => $wallMs,
        'exec_ms' => $execMs,
        'rss_kb'  => $rssKb,
        'events'  => $events,
        'dropped' => $dropped,
        'syms'    => $syms,
    ];
}

function percentile(array $vals, float $p): float {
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

echo "=== inspector-php CK05 PHP benchmarks ({$php}, alternating-order, warmup={$warmup}, runs={$runs}) ===\n";

$configNames = array_keys($configs);

foreach ($workloads as $wName => $wl) {
    $script = $wl['script'];
    $reqs = $wl['reqs'];
    echo "\nWorkload: {$wName} (reqs/run={$reqs}, default buffer=65536)\n";

    for ($i = 0; $i < $warmup; $i++) {
        $order = ($i % 2 === 1) ? array_reverse($configNames) : $configNames;
        foreach ($order as $cName) {
            runOnce($timeBin, $php, $configs[$cName]['args'], $script);
            if ($configs[$cName]['cleanup']) {
                cleanDir($traceDir);
            }
        }
    }

    $execSamples = [];
    $rssSamples = [];
    $eventStats = [];
    $traceBytes = 0;
    foreach ($configNames as $cName) {
        $execSamples[$cName] = [];
        $rssSamples[$cName] = [];
        $eventStats[$cName] = ['events' => 0, 'dropped' => 0, 'syms' => 0];
    }

    for ($i = 0; $i < $runs; $i++) {
        $order = ($i % 2 === 1) ? array_reverse($configNames) : $configNames;
        foreach ($order as $cName) {
            $res = runOnce($timeBin, $php, $configs[$cName]['args'], $script);
            $execSamples[$cName][] = $res['exec_ms'];
            $rssSamples[$cName][] = $res['rss_kb'];
            $eventStats[$cName] = [
                'events'  => $res['events'],
                'dropped' => $res['dropped'],
                'syms'    => $res['syms'],
            ];
            if ($configs[$cName]['cleanup']) {
                $files = glob($traceDir . '/trace_*.itrace') ?: [];
                if (!empty($files)) {
                    $traceBytes = filesize($files[0]) ?: 0;
                }
                cleanDir($traceDir);
            }
        }
    }

    printf(
        "%-14s %9s %9s %9s %10s %8s %9s %9s\n",
        'Config',
        'Med(ms)',
        'P95(ms)',
        'Overhead',
        'Req/s',
        'RSS(MiB)',
        'Events',
        'Dropped'
    );
    echo str_repeat('-', 86) . "\n";

    $baseMed = percentile($execSamples['vanilla'], 50.0);

    foreach ($configNames as $cName) {
        $med = percentile($execSamples[$cName], 50.0);
        $p95 = percentile($execSamples[$cName], 95.0);
        $rssMib = percentile($rssSamples[$cName], 50.0) / 1024.0;
        $rps = ($med > 0.0) ? ($reqs / ($med / 1000.0)) : 0.0;
        $ovh = ($cName === 'vanilla')
            ? 'baseline'
            : sprintf('%+.1f%%', (($med - $baseMed) / $baseMed) * 100.0);

        printf(
            "%-14s %9.2f %9.2f %9s %10.1f %8.1f %9d %9d\n",
            $cName,
            $med,
            $p95,
            $ovh,
            $rps,
            $rssMib,
            $eventStats[$cName]['events'],
            $eventStats[$cName]['dropped']
        );
    }

    if ($traceBytes > 0) {
        printf("deep_dump trace size: %.2f MiB (%d bytes)\n", $traceBytes / (1024.0 * 1024.0), $traceBytes);
    }
}

// OPcache cold vs warm comparison on app_with_vendor (vanilla vs always_on).
echo "\nWorkload: app_with_vendor (OPcache cold vs warm file_cache)\n";
printf("%-24s %9s %9s %9s %8s\n", 'Config', 'Med(ms)', 'P95(ms)', 'Overhead', 'RSS(MiB)');
echo str_repeat('-', 64) . "\n";

$opcacheCases = [
    'opcache_cold_vanilla'   => ['args' => ['-d', 'opcache.enable_cli=1', '-d', "opcache.file_cache={$opcacheDir}"], 'cold' => true],
    'opcache_cold_always_on' => ['args' => ['-d', 'opcache.enable_cli=1', '-d', "opcache.file_cache={$opcacheDir}", '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=always_on', '-d', 'inspector.socket='], 'cold' => true],
    'opcache_warm_vanilla'   => ['args' => ['-d', 'opcache.enable_cli=1', '-d', "opcache.file_cache={$opcacheDir}"], 'cold' => false],
    'opcache_warm_always_on' => ['args' => ['-d', 'opcache.enable_cli=1', '-d', "opcache.file_cache={$opcacheDir}", '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=always_on', '-d', 'inspector.socket='], 'cold' => false],
];

$opMed = [];
$opP95 = [];
$opRss = [];
$opScript = $workloads['app_with_vendor']['script'];

foreach ($opcacheCases as $name => $case) {
    $execs = [];
    $rss = [];
    if (!$case['cold']) {
        // Prime file_cache once for warm tests.
        cleanDir($opcacheDir);
        runOnce($timeBin, $php, $case['args'], $opScript);
    }
    for ($i = 0; $i < $runs; $i++) {
        if ($case['cold']) {
            cleanDir($opcacheDir);
        }
        $res = runOnce($timeBin, $php, $case['args'], $opScript);
        $execs[] = $res['exec_ms'];
        $rss[] = $res['rss_kb'];
    }
    $opMed[$name] = percentile($execs, 50.0);
    $opP95[$name] = percentile($execs, 95.0);
    $opRss[$name] = percentile($rss, 50.0) / 1024.0;
}

foreach ($opcacheCases as $name => $case) {
    $baseKey = $case['cold'] ? 'opcache_cold_vanilla' : 'opcache_warm_vanilla';
    $ovh = ($name === $baseKey)
        ? 'baseline'
        : sprintf('%+.1f%%', (($opMed[$name] - $opMed[$baseKey]) / $opMed[$baseKey]) * 100.0);
    printf("%-24s %9.2f %9.2f %9s %8.1f\n", $name, $opMed[$name], $opP95[$name], $ovh, $opRss[$name]);
}

cleanDir($traceDir);
cleanDir($opcacheDir);
@rmdir($traceDir);
@rmdir($opcacheDir);
