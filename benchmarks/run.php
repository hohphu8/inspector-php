<?php

// CK05 benchmark harness comparing 6 configurations across PHP workloads.
// Uses round-robin interleaved runs to cancel CPU frequency / thermal drift.

declare(strict_types=1);

$root = realpath(__DIR__ . '/..');
$php = getenv('PHP_BIN') ?: 'php8.4';
$ext = $root . '/ext/modules/inspector.so';
$warmup = (int) (getenv('BENCH_WARMUP') ?: 2);
$runs = (int) (getenv('BENCH_RUNS') ?: 9);

if (!is_file($ext)) {
    fwrite(STDERR, "Extension not built: {$ext}\nRun `make all` first.\n");
    exit(1);
}

$traceDir = sys_get_temp_dir() . '/inspector_bench_' . getmypid();
@mkdir($traceDir, 0777, true);

$workloads = [
    'app_with_vendor' => __DIR__ . '/workloads/app_with_vendor.php',
    'tight_calls'     => __DIR__ . '/workloads/tight_calls.php',
    'fiber_churn'     => __DIR__ . '/workloads/fiber_churn.php',
];

$configs = [
    'vanilla' => [
        'args' => ['-n'],
        'cleanup' => false,
    ],
    'ext_disabled' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=0'],
        'cleanup' => false,
    ],
    'observer_only' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=observer_only'],
        'cleanup' => false,
    ],
    'always_on' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=always_on', '-d', 'inspector.buffer_capacity=1048576'],
        'cleanup' => false,
    ],
    'deep' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=deep', '-d', 'inspector.buffer_capacity=1048576'],
        'cleanup' => false,
    ],
    'deep_dump' => [
        'args' => ['-n', '-d', "extension={$ext}", '-d', 'inspector.enabled=1', '-d', 'inspector.mode=deep', '-d', 'inspector.buffer_capacity=1048576', '-d', "inspector.trace_dir={$traceDir}"],
        'cleanup' => true,
    ],
];

function cleanDir(string $dir): void {
    foreach (glob($dir . '/*') ?: [] as $f) {
        @unlink($f);
    }
}

/**
 * @return array{wall_ms: float, exec_ms: float}
 */
function runOnce(string $php, array $args, string $script): array {
    $cmdParts = [escapeshellarg($php)];
    foreach ($args as $a) {
        $cmdParts[] = escapeshellarg($a);
    }
    $cmdParts[] = escapeshellarg($script);
    $cmd = implode(' ', $cmdParts);

    $out = [];
    $t0 = hrtime(true);
    exec($cmd, $out, $rc);
    $t1 = hrtime(true);

    if ($rc !== 0) {
        fwrite(STDERR, "Command failed (rc={$rc}): {$cmd}\n");
        exit(1);
    }

    $wallMs = ($t1 - $t0) / 1_000_000.0;
    $execMs = $wallMs;
    foreach ($out as $line) {
        if (str_starts_with($line, 'EXEC_MS=')) {
            $execMs = (float) substr($line, 8);
        }
    }

    return ['wall_ms' => $wallMs, 'exec_ms' => $execMs];
}

function median(array $vals): float {
    sort($vals);
    $n = count($vals);
    $mid = intdiv($n, 2);
    return ($n % 2 === 1) ? $vals[$mid] : ($vals[$mid - 1] + $vals[$mid]) / 2.0;
}

echo "=== inspector-php CK05 PHP benchmarks ({$php}, interleaved, warmup={$warmup}, runs={$runs}) ===\n";

foreach ($workloads as $wName => $script) {
    echo "\nWorkload: {$wName}\n";

    // Warmup in round-robin order.
    for ($i = 0; $i < $warmup; $i++) {
        foreach ($configs as $cfg) {
            runOnce($php, $cfg['args'], $script);
            if ($cfg['cleanup']) {
                cleanDir($traceDir);
            }
        }
    }

    $wallSamples = [];
    $execSamples = [];
    $traceBytes = 0;
    foreach ($configs as $cName => $_) {
        $wallSamples[$cName] = [];
        $execSamples[$cName] = [];
    }

    // Measured rounds in interleaved order.
    for ($i = 0; $i < $runs; $i++) {
        foreach ($configs as $cName => $cfg) {
            $res = runOnce($php, $cfg['args'], $script);
            $wallSamples[$cName][] = $res['wall_ms'];
            $execSamples[$cName][] = $res['exec_ms'];
            if ($cfg['cleanup']) {
                $files = glob($traceDir . '/trace_*.itrace') ?: [];
                if (!empty($files)) {
                    $traceBytes = filesize($files[0]) ?: 0;
                }
                cleanDir($traceDir);
            }
        }
    }

    printf(
        "%-15s %10s %10s %10s %10s %10s\n",
        'Config',
        'Exec(ms)',
        'ExecOvh',
        'Wall(ms)',
        'WallOvh',
        'MinExec'
    );
    echo str_repeat('-', 70) . "\n";

    $baseExec = median($execSamples['vanilla']);
    $baseWall = median($wallSamples['vanilla']);

    foreach ($configs as $cName => $_) {
        $medExec = median($execSamples[$cName]);
        $medWall = median($wallSamples[$cName]);
        $minExec = min($execSamples[$cName]);

        if ($cName === 'vanilla') {
            $execOvh = 'baseline';
            $wallOvh = 'baseline';
        } else {
            $execOvh = sprintf('%+.1f%%', (($medExec - $baseExec) / $baseExec) * 100.0);
            $wallOvh = sprintf('%+.1f%%', (($medWall - $baseWall) / $baseWall) * 100.0);
        }

        printf(
            "%-15s %10.2f %10s %10.2f %10s %10.2f\n",
            $cName,
            $medExec,
            $execOvh,
            $medWall,
            $wallOvh,
            $minExec
        );
    }

    if ($traceBytes > 0) {
        printf("deep_dump trace size: %.2f MiB (%d bytes)\n", $traceBytes / (1024.0 * 1024.0), $traceBytes);
    }
}

cleanDir($traceDir);
@rmdir($traceDir);
