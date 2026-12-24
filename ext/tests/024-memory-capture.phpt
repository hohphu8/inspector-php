--TEST--
inspector.memory_enabled captures aligned int64_t memory snapshots with zero self-interference
--EXTENSIONS--
inspector
--FILE--
<?php
$dir = sys_get_temp_dir() . '/inspector_mem_phpt_' . getmypid();
@mkdir($dir, 0777, true);

$script = $dir . '/mem_test.php';
file_put_contents($script, <<<'PHP'
<?php
$retained = [];

function noop(): int {
    return 1;
}

function allocRetain(): void {
    global $retained;
    $retained[] = str_repeat('A', 262144);
}

function releaseRetained(): void {
    global $retained;
    $retained = [];
}

function transientAlloc(): int {
    $tmp = str_repeat('B', 262144);
    $len = strlen($tmp);
    unset($tmp);
    return $len;
}

function allocThenThrow(): void {
    global $retained;
    $retained[] = str_repeat('C', 131072);
    throw new RuntimeException('unwind-mem');
}

// Warmup symbol interning once, then measure steady-state calls
noop();
for ($i = 0; $i < 50; $i++) {
    noop();
}
allocRetain();
transientAlloc();
releaseRetained();
try {
    allocThenThrow();
} catch (RuntimeException $e) {
}
releaseRetained();

$f = new Fiber(function (): void {
    $buf = str_repeat('F', 65536);
    Fiber::suspend(strlen($buf));
    unset($buf);
});
$f->start();
$f->resume();

$st = inspector_status();
$evs = inspector_events();

echo "mode={$st['mode']} mem_en=" . ($st['memory_enabled'] ? 1 : 0)
    . " ev={$st['event_count']} msamp={$st['memory_sample_count']}\n";

if (!$st['memory_enabled']) {
    $allNull = true;
    foreach ($evs as $e) {
        if (array_key_exists('memory_bytes', $e) && $e['memory_bytes'] !== null) {
            $allNull = false;
            break;
        }
    }
    echo "all_null=" . ($allNull ? 1 : 0) . "\n";
    exit(0);
}

// Match func_begin/func_end deltas per function name
$stack = [];
$deltas = [];
$fiberSwitchesWithMem = 0;
$unwoundWithMem = 0;
foreach ($evs as $e) {
    if ($e['type'] === 'fiber_switch') {
        if (is_int($e['memory_bytes']) && $e['memory_bytes'] > 0) {
            $fiberSwitchesWithMem++;
        }
    } elseif ($e['type'] === 'func_begin') {
        $stack[] = [$e['name'], $e['memory_bytes']];
    } elseif ($e['type'] === 'func_end' && !empty($stack)) {
        [$fn, $m0] = array_pop($stack);
        $delta = $e['memory_bytes'] - $m0;
        $deltas[$fn][] = $delta;
        if (($e['flags'] & 2) !== 0 && is_int($e['memory_bytes']) && $e['memory_bytes'] > 0) {
            $unwoundWithMem++;
        }
    }
}

$noopDeltas = array_slice($deltas['noop'] ?? [], 1);
$noopNonZero = 0;
foreach ($noopDeltas as $d) {
    if ($d !== 0) {
        $noopNonZero++;
    }
}
$allocDelta = $deltas['allocRetain'][0] ?? 0;
$rel1Delta = $deltas['releaseRetained'][0] ?? 0;
$transDelta = $deltas['transientAlloc'][0] ?? -1;
$throwDelta = $deltas['allocThenThrow'][0] ?? 0;

echo "noop_nonzero={$noopNonZero}\n";
echo "alloc_ge_256k=" . ($allocDelta >= 262144 ? 1 : 0) . "\n";
echo "release_le_neg256k=" . ($rel1Delta <= -262144 ? 1 : 0) . "\n";
echo "transient_zero=" . ($transDelta === 0 ? 1 : 0) . "\n";
echo "throw_ge_128k=" . ($throwDelta >= 131072 ? 1 : 0) . "\n";
echo "unwound_mem=" . ($unwoundWithMem >= 1 ? 1 : 0) . "\n";
echo "fiber_mem=" . ($fiberSwitchesWithMem >= 4 ? 1 : 0) . "\n";
PHP
);

$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$runs = [
    ['always_on', 0, 65536],
    ['always_on', 1, 65536],
    ['deep', 1, 65536],
];
foreach ($runs as [$mode, $mem, $cap]) {
    $cmd = sprintf(
        '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.mode=%s -d inspector.memory_enabled=%d -d inspector.buffer_capacity=%d %s',
        escapeshellarg(PHP_BINARY),
        escapeshellarg($extPath),
        escapeshellarg($mode),
        $mem,
        $cap,
        escapeshellarg($script)
    );
    $out = shell_exec($cmd);
    // Strip variable event count lines for deterministic EXPECT
    foreach (explode("\n", trim((string)$out)) as $line) {
        if (str_starts_with($line, 'mode=')) {
            preg_match('/mode=(\S+) mem_en=(\d+) ev=(\d+) msamp=(\d+)/', $line, $m);
            $aligned = ($m[2] === '1') ? ($m[3] === $m[4] && (int)$m[3] > 0) : ($m[4] === '0');
            echo "mode={$m[1]} mem_en={$m[2]} aligned=" . ($aligned ? 1 : 0) . "\n";
        } else {
            echo $line . "\n";
        }
    }
}

// Truncation test: buffer_capacity=6 with memory_enabled=1 keeps memory_sample_count == event_count
$truncCode = 'function f(){return 1;} for($i=0;$i<10;$i++) f(); $s=inspector_status(); echo "trunc ev=" . $s["event_count"] . " msamp=" . $s["memory_sample_count"] . " drop=" . ($s["dropped_count"]>0?1:0) . " inc=" . ($s["incomplete"]?1:0) . "\n";';
$truncCmd = sprintf(
    '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on -d inspector.memory_enabled=1 -d inspector.buffer_capacity=6 -r %s',
    escapeshellarg(PHP_BINARY),
    escapeshellarg($extPath),
    escapeshellarg($truncCode)
);
echo shell_exec($truncCmd);

@unlink($script);
@rmdir($dir);
?>
--EXPECT--
mode=always_on mem_en=0 aligned=1
all_null=1
mode=always_on mem_en=1 aligned=1
noop_nonzero=0
alloc_ge_256k=1
release_le_neg256k=1
transient_zero=1
throw_ge_128k=1
unwound_mem=1
fiber_mem=1
mode=deep mem_en=1 aligned=1
noop_nonzero=0
alloc_ge_256k=1
release_le_neg256k=1
transient_zero=1
throw_ge_128k=1
unwound_mem=1
fiber_mem=1
trunc ev=6 msamp=6 drop=1 inc=1
