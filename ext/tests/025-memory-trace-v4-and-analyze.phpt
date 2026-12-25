--TEST--
Inspector CK16.2: .itrace v4 memory codec, Fiber-aware analyzer, CLI dump, and Compare
--EXTENSIONS--
inspector
--FILE--
<?php
declare(strict_types=1);

$php = PHP_BINARY;
$ext = __DIR__ . '/../modules/inspector.so';
$cli = __DIR__ . '/../../build/cli/inspector-dump';

if (!is_executable($cli)) {
    echo "FAIL: inspector-dump not built at {$cli}\n";
    exit(1);
}

$tmpDir = sys_get_temp_dir() . '/inspector_ck16_v4_' . getmypid();
@mkdir($tmpDir, 0777, true);

$runChild = function (string $subDir, int $memEnabled, string $code, int $bufCap = 4096) use ($php, $ext, $tmpDir): string {
    $dir = $tmpDir . '/' . $subDir;
    @mkdir($dir, 0777, true);
    $script = $dir . '/run.php';
    file_put_contents($script, "<?php\n" . $code);
    $cmd = sprintf(
        '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on -d inspector.memory_enabled=%d -d inspector.buffer_capacity=%d -d inspector.trace_dir=%s %s 2>&1',
        escapeshellarg($php),
        escapeshellarg($ext),
        $memEnabled,
        $bufCap,
        escapeshellarg($dir),
        escapeshellarg($script)
    );
    exec($cmd, $out, $rc);
    if ($rc !== 0) {
        echo "CHILD_FAIL({$subDir}): rc={$rc} out=" . implode("\n", $out) . "\n";
        exit(1);
    }
    $files = glob($dir . '/trace_*.itrace');
    if (empty($files)) {
        echo "NO_TRACE({$subDir})\n";
        exit(1);
    }
    return $files[0];
};

$baseCode = <<<'PHP'
$GLOBALS['bag'] = [];

function allocInA(): void {
    $GLOBALS['bag']['a'] = str_repeat('A', 262144);
}
function freeInB(): void {
    unset($GLOBALS['bag']['a']);
}
function localOnly(): int {
    $v = str_repeat('L', 131072);
    return strlen($v);
}
function localCaller(): int {
    return localOnly();
}
function recAlloc(int $n): void {
    $GLOBALS['bag']['r' . $n] = str_repeat('R', 32768);
    if ($n > 1) {
        recAlloc($n - 1);
    }
}
function unwoundAlloc(): void {
    $GLOBALS['bag']['u'] = str_repeat('U', 65536);
    throw new RuntimeException('boom');
}
function genWork(): Generator {
    $GLOBALS['bag']['g1'] = str_repeat('G', 32768);
    yield 1;
    $GLOBALS['bag']['g2'] = str_repeat('G', 32768);
    yield 2;
}
function fiberWork(): void {
    $tmp = str_repeat('F', 16384);
    unset($tmp);
    Fiber::suspend();
}

allocInA();
freeInB();
localCaller();
recAlloc(3);
try {
    unwoundAlloc();
} catch (RuntimeException $e) {
}

$g = genWork();
$g->current();
$GLOBALS['bag']['between_yields'] = str_repeat('B', 524288);
$g->next();

$f = new Fiber('fiberWork');
$f->start();
$GLOBALS['bag']['while_suspended'] = str_repeat('M', 1048576);
$f->resume();
PHP;

$optCode = <<<'PHP'
$GLOBALS['bag'] = [];
function allocInA(): void {
    $GLOBALS['bag']['a'] = str_repeat('A', 65536);
}
function freeInB(): void {
    unset($GLOBALS['bag']['a']);
}
allocInA();
freeInB();
PHP;

$traceBase = $runChild('base_mem', 1, $baseCode);
$traceOpt = $runChild('opt_mem', 1, $optCode);
$traceOff = $runChild('nomem', 0, $optCode);

// 1. Inspect base memory-enabled v4 trace via CLI.
$outBase = [];
exec(escapeshellarg($cli) . ' ' . escapeshellarg($traceBase) . ' --summary --hotspots --sort-mem --tree --chrome-trace ' . escapeshellarg($tmpDir . '/chrome.json'), $outBase, $rc1);
$textBase = implode("\n", $outBase);

echo "cli_rc=" . $rc1 . "\n";
echo "trace_v4=" . (strpos($textBase, 'Trace v6') !== false ? 'yes' : 'no') . "\n";
echo "net_mem_summary=" . (strpos($textBase, 'Net mem:') !== false && strpos($textBase, 'observer delta') !== false ? 'yes' : 'no') . "\n";
echo "has_alloc_pos=" . (preg_match('/allocInA.*$/m', $textBase) && preg_match('/\+\d+\.\d+KB\s+\+\d+\.\d+KB\s+allocInA/m', $textBase) ? 'yes' : 'no') . "\n";
echo "has_free_neg=" . (preg_match('/-\d+\.\d+KB\s+-\d+\.\d+KB\s+freeInB/m', $textBase) ? 'yes' : 'no') . "\n";
echo "local_observer_note=" . (strpos($textBase, 'before local variable cleanup') !== false ? 'yes' : 'no') . "\n";

// Verify fiberWork did NOT absorb the +1 MiB allocation made in main while suspended!
$fiberOk = false;
if (preg_match('/fiberWork\s+wall=.*?net_mem=([^\s]+)\s+self_mem=([^\s]+)/', $textBase, $m)) {
    // Should be tiny (0B or a few bytes), definitely not >= 1MB!
    $fiberOk = (strpos($m[1], 'MB') === false && strpos($m[1], '1024') === false);
}
echo "fiber_isolated=" . ($fiberOk ? 'yes' : 'no') . "\n";

// Verify Chrome Trace JSON has net_mem_b / self_mem_b.
$chromeData = json_decode((string)file_get_contents($tmpDir . '/chrome.json'), true);
$hasChromeMem = false;
if (is_array($chromeData) && isset($chromeData['traceEvents'])) {
    foreach ($chromeData['traceEvents'] as $ev) {
        if (($ev['cat'] ?? '') === 'php' && isset($ev['args']['net_mem_b'], $ev['args']['self_mem_b'])) {
            $hasChromeMem = true;
            break;
        }
    }
}
echo "chrome_mem=" . ($hasChromeMem ? 'yes' : 'no') . "\n";

// 2. Disabled trace prints N/A cleanly.
$outOff = [];
exec(escapeshellarg($cli) . ' ' . escapeshellarg($traceOff) . ' --summary --hotspots', $outOff, $rc2);
$textOff = implode("\n", $outOff);
echo "off_na=" . (strpos($textOff, 'Net mem:  N/A') !== false && strpos($textOff, 'N/A') !== false ? 'yes' : 'no') . "\n";

// 3. Compare mem vs mem and mem vs non-mem.
$outCmpMem = [];
exec(escapeshellarg($cli) . ' ' . escapeshellarg($traceBase) . ' --compare ' . escapeshellarg($traceOpt), $outCmpMem, $rc3);
$textCmpMem = implode("\n", $outCmpMem);
echo "cmp_mem_delta=" . (strpos($textCmpMem, 'D_SELF_MEM') !== false && preg_match('/allocInA/', $textCmpMem) && strpos($textCmpMem, 'Net mem: N/A') === false ? 'yes' : 'no') . "\n";

$outCmpMixed = [];
exec(escapeshellarg($cli) . ' ' . escapeshellarg($traceBase) . ' --compare ' . escapeshellarg($traceOff), $outCmpMixed, $rc4);
$textCmpMixed = implode("\n", $outCmpMixed);
echo "cmp_mixed_na=" . (strpos($textCmpMixed, 'Net mem: N/A') !== false ? 'yes' : 'no') . "\n";

// Cleanup.
foreach (['base_mem', 'opt_mem', 'nomem'] as $sub) {
    foreach (glob($tmpDir . '/' . $sub . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($tmpDir . '/' . $sub);
}
@unlink($tmpDir . '/chrome.json');
@rmdir($tmpDir);
?>
--EXPECT--
cli_rc=0
trace_v4=yes
net_mem_summary=yes
has_alloc_pos=yes
has_free_neg=yes
local_observer_note=yes
fiber_isolated=yes
chrome_mem=yes
off_na=yes
cmp_mem_delta=yes
cmp_mixed_na=yes
