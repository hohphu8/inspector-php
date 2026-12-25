--TEST--
Inspector CK20: exceptions, rethrows, PHP warnings/deprecations, @ suppression, uncaught fatal dedup, and v5 CLI dump
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=always_on
inspector.socket=
inspector.trace_dir=
--FILE--
<?php

function throwCaughtAndRethrow(): void {
    try {
        throw new RuntimeException('Token leak https://alice:secret123@api.local/v1/x?key=xyz', 77);
    } catch (RuntimeException $e) {
        try {
            throw $e;
        } catch (RuntimeException $e2) {
            // handled
        }
    }
}

function triggerPhpErrors(): void {
    for ($i = 0; $i < 3; $i++) {
        trigger_error("deprecated loop #$i", E_USER_DEPRECATED);
    }
    @trigger_error('silenced warning', E_USER_WARNING);
}

throwCaughtAndRethrow();
triggerPhpErrors();

$errs = inspector_errors();
$st = inspector_status();
echo "status_err_count=" . $st['error_count'] . " dropped=" . $st['dropped_errors'] . "\n";
echo "captured=" . count($errs) . "\n";
echo "e0=" . $errs[0]['kind'] . "|" . $errs[0]['severity'] . "|" . $errs[0]['type']
    . "|rethrow=" . $errs[0]['rethrow_count']
    . "|uncaught=" . ($errs[0]['uncaught'] ? '1' : '0')
    . "|redacted=" . ((str_contains($errs[0]['message'], '<redacted>') && !str_contains($errs[0]['message'], 'secret123') && !str_contains($errs[0]['message'], 'key=xyz')) ? '1' : '0')
    . "|func=" . $errs[0]['origin_func'] . "\n";
echo "e1=" . $errs[1]['kind'] . "|" . $errs[1]['severity'] . "|" . $errs[1]['type']
    . "|supp=" . ($errs[1]['suppressed'] ? '1' : '0') . "\n";
echo "e4=" . $errs[4]['kind'] . "|" . $errs[4]['severity'] . "|" . $errs[4]['type']
    . "|supp=" . ($errs[4]['suppressed'] ? '1' : '0') . "\n";

// Subprocess 1: exit() must NOT be recorded as an exception (UnwindExit/GracefulExit ignored).
$root = dirname(__DIR__, 2);
$extSo = $root . '/ext/modules/inspector.so';
$dumpBin = $root . '/build/cli/inspector-dump';
$tmpDir = sys_get_temp_dir() . '/inspector_ck20_phpt_' . getmypid();
@mkdir($tmpDir, 0777, true);

try {
    $exitDir = $tmpDir . '/exit_trace';
    @mkdir($exitDir, 0777, true);
    $cmdExit = sprintf(
        '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.socket= -d inspector.trace_dir=%s -r %s 2>&1',
        escapeshellarg(PHP_BINARY),
        escapeshellarg($extSo),
        escapeshellarg($exitDir),
        escapeshellarg('function f(){ exit(0); } f();')
    );
    exec($cmdExit, $out1, $rc1);
    $exitTrace = glob($exitDir . '/*.itrace')[0] ?? '';
    $dump1 = shell_exec(escapeshellarg($dumpBin) . ' ' . escapeshellarg($exitTrace) . ' --errors');
    echo "exit_errors_zero=" . (str_contains((string)$dump1, 'total=0') ? '1' : '0') . "\n";

    // Subprocess 2: uncaught exception must be marked UNCAUGHT and NOT duplicated as E_ERROR.
    $uncDir = $tmpDir . '/uncaught_trace';
    @mkdir($uncDir, 0777, true);
    $cmdUnc = sprintf(
        '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.socket= -d inspector.trace_dir=%s -r %s 2>&1',
        escapeshellarg(PHP_BINARY),
        escapeshellarg($extSo),
        escapeshellarg($uncDir),
        escapeshellarg('function boom(){ throw new InvalidArgumentException("bad input"); } boom();')
    );
    exec($cmdUnc, $out2, $rc2);
    $uncTrace = glob($uncDir . '/*.itrace')[0] ?? '';
    $dump2 = (string)shell_exec(escapeshellarg($dumpBin) . ' ' . escapeshellarg($uncTrace) . ' --errors --insights');
    echo "uncaught_rc_nonzero=" . ($rc2 !== 0 ? '1' : '0') . "\n";
    echo "uncaught_single_dedup=" . (str_contains($dump2, 'total=1, exceptions=1, uncaught=1, php_errors=0') ? '1' : '0') . "\n";
    echo "uncaught_insight=" . (str_contains($dump2, 'err.uncaught_exception') ? '1' : '0') . "\n";
} finally {
    foreach (glob($tmpDir . '/*/*.itrace') ?: [] as $f) @unlink($f);
    foreach (glob($tmpDir . '/*', GLOB_ONLYDIR) ?: [] as $d) @rmdir($d);
    @rmdir($tmpDir);
}
?>
--EXPECTF--
Deprecated: deprecated loop #0 in %s on line %d

Deprecated: deprecated loop #1 in %s on line %d

Deprecated: deprecated loop #2 in %s on line %d
status_err_count=5 dropped=0
captured=5
e0=exception|error|RuntimeException|rethrow=1|uncaught=0|redacted=1|func=throwCaughtAndRethrow
e1=php_error|deprecation|E_USER_DEPRECATED|supp=0
e4=php_error|warning|E_USER_WARNING|supp=1
exit_errors_zero=1
uncaught_rc_nonzero=1
uncaught_single_dedup=1
uncaught_insight=1
