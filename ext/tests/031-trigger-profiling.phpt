--TEST--
Inspector CK23: trigger-based profiling (on-demand header/query/cookie + token, URI filters, tail slow/error/N+1, inspector_trigger, v7 CLI)
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/pdo.so') || !file_exists($extDir . '/pdo_sqlite.so')) {
    echo 'skip pdo_sqlite extension not available in ' . $extDir;
}
?>
--FILE--
<?php
$tmpDir = sys_get_temp_dir() . '/inspector_ck23_phpt_' . getmypid();
@mkdir($tmpDir, 0755, true);
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$dumpBin = realpath(__DIR__ . '/../../build/cli/inspector-dump');

function runCase(string $extPath, string $traceDir, array $ini, array $env, string $code): array {
    foreach (glob($traceDir . '/*.itrace') ?: [] as $f) {
        @unlink($f);
    }
    $extDir = PHP_EXTENSION_DIR;
    $args = [
        PHP_BINARY,
        '-n',
        '-d', 'extension=' . $extDir . '/pdo.so',
        '-d', 'extension=' . $extDir . '/pdo_sqlite.so',
        '-d', 'extension=' . $extPath,
        '-d', 'inspector.enabled=1',
        '-d', 'inspector.mode=always_on',
        '-d', 'inspector.socket=',
        '-d', 'inspector.trace_dir=' . $traceDir,
    ];
    foreach ($ini as $k => $v) {
        $args[] = '-d';
        $args[] = $k . '=' . $v;
    }
    $args[] = '-r';
    $args[] = $code;

    $fullEnv = array_merge($_ENV, getenv() ?: [], $env);
    $desc = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $proc = proc_open($args, $desc, $pipes, null, $fullEnv);
    $stdout = stream_get_contents($pipes[1]);
    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($proc);
    $files = glob($traceDir . '/*.itrace') ?: [];
    return ['rc' => $rc, 'out' => trim($stdout), 'err' => trim($stderr), 'files' => $files];
}

try {
    // 1. On-demand token: missing or wrong token skips recording; valid header/query/cookie captures
    $rMiss = runCase($extPath, $tmpDir,
        ['inspector.trigger_token' => 's3cr3t'],
        ['REQUEST_URI' => '/api/orders'],
        '$st = inspector_status(); echo json_encode([$st["trigger_mode"], $st["recording"], $st["head_triggered"]]);'
    );
    echo "1_miss: files=" . count($rMiss['files']) . " " . $rMiss['out'] . "\n";

    $rWrong = runCase($extPath, $tmpDir,
        ['inspector.trigger_token' => 's3cr3t'],
        ['REQUEST_URI' => '/api/orders', 'HTTP_X_INSPECTOR_PROFILE' => 'wrong'],
        'echo inspector_status()["recording"] ? "rec" : "skip";'
    );
    echo "1_wrong: files=" . count($rWrong['files']) . " " . $rWrong['out'] . "\n";

    $rHdr = runCase($extPath, $tmpDir,
        ['inspector.trigger_token' => 's3cr3t'],
        ['REQUEST_URI' => '/api/orders', 'HTTP_X_INSPECTOR_PROFILE' => 's3cr3t'],
        '$st = inspector_status(); echo json_encode([$st["recording"], $st["head_triggered"], $st["trigger_reasons"]]);'
    );
    echo "1_hdr: files=" . count($rHdr['files']) . " " . $rHdr['out'] . "\n";

    $rQry = runCase($extPath, $tmpDir,
        ['inspector.trigger_token' => 's3cr3t', 'inspector.trigger_query' => '_prof'],
        ['REQUEST_URI' => '/api/orders?_prof=s3cr3t'],
        'echo inspector_status()["head_triggered"] ? "ok" : "no";'
    );
    echo "1_qry: files=" . count($rQry['files']) . " " . $rQry['out'] . "\n";

    $rCk = runCase($extPath, $tmpDir,
        ['inspector.trigger_token' => 's3cr3t', 'inspector.trigger_cookie' => 'prof_ck'],
        ['REQUEST_URI' => '/api/orders', 'HTTP_COOKIE' => 'a=1; prof_ck=s3cr3t'],
        'echo inspector_status()["head_triggered"] ? "ok" : "no";'
    );
    echo "1_ck: files=" . count($rCk['files']) . " " . $rCk['out'] . "\n";

    // 2. URI exclude_uris and include_uris
    $rExcl = runCase($extPath, $tmpDir,
        ['inspector.exclude_uris' => '/health,/metrics'],
        ['REQUEST_URI' => '/health?k=1'],
        '$st = inspector_status(); echo ($st["recording"] ? "rec" : "skip") . ":" . ($st["excluded_by_uri"] ? "excl" : "ok");'
    );
    echo "2_excl: files=" . count($rExcl['files']) . " " . $rExcl['out'] . "\n";

    $rInclMiss = runCase($extPath, $tmpDir,
        ['inspector.include_uris' => '/api/*'],
        ['REQUEST_URI' => '/public/home'],
        'echo inspector_status()["recording"] ? "rec" : "skip";'
    );
    echo "2_incl_miss: files=" . count($rInclMiss['files']) . " " . $rInclMiss['out'] . "\n";

    $rInclHit = runCase($extPath, $tmpDir,
        ['inspector.include_uris' => '/api/*'],
        ['REQUEST_URI' => '/api/v1/users'],
        'echo inspector_status()["recording"] ? "rec" : "skip";'
    );
    echo "2_incl_hit: files=" . count($rInclHit['files']) . " " . $rInclHit['out'] . "\n";

    // 3. Tail triggers: slow_ms (fast suppressed, slow emitted)
    $rFast = runCase($extPath, $tmpDir,
        ['inspector.trigger_slow_ms' => '50'],
        ['REQUEST_URI' => '/fast'],
        'echo inspector_status()["trigger_mode"];'
    );
    echo "3_fast: files=" . count($rFast['files']) . " " . $rFast['out'] . "\n";

    $rSlow = runCase($extPath, $tmpDir,
        ['inspector.trigger_slow_ms' => '20'],
        ['REQUEST_URI' => '/slow'],
        'usleep(30000); echo "done";'
    );
    $dumpSlow = ($dumpBin && count($rSlow['files']) === 1)
        ? shell_exec(escapeshellarg($dumpBin) . ' ' . escapeshellarg($rSlow['files'][0]) . ' --summary')
        : '';
    echo "3_slow: files=" . count($rSlow['files']) . " trigger_slow=" . (str_contains((string)$dumpSlow, 'Trigger:  slow') ? 'yes' : 'no') . "\n";

    // 4. Tail trigger: on_error (suppressed @ warning ignored, active error emitted)
    $rSuppErr = runCase($extPath, $tmpDir,
        ['inspector.trigger_on_error' => '1'],
        ['REQUEST_URI' => '/supp'],
        '@trigger_error("ignored", E_USER_WARNING); echo "ok";'
    );
    echo "4_supp_err: files=" . count($rSuppErr['files']) . "\n";

    $rActErr = runCase($extPath, $tmpDir,
        ['inspector.trigger_on_error' => '1'],
        ['REQUEST_URI' => '/err'],
        'try { throw new RuntimeException("boom"); } catch (Throwable $e) {} echo "ok";'
    );
    $dumpErr = ($dumpBin && count($rActErr['files']) === 1)
        ? shell_exec(escapeshellarg($dumpBin) . ' ' . escapeshellarg($rActErr['files'][0]) . ' --summary')
        : '';
    echo "4_act_err: files=" . count($rActErr['files']) . " trigger_err=" . (str_contains((string)$dumpErr, 'Trigger:  error') ? 'yes' : 'no') . "\n";

    // 5. Tail trigger: N+1 + programmatic inspector_trigger()
    $rN1 = runCase($extPath, $tmpDir,
        ['inspector.trigger_on_n_plus_one' => '1'],
        ['REQUEST_URI' => '/n1'],
        '$pdo = new PDO("sqlite::memory:"); $pdo->exec("CREATE TABLE t (id INT)"); $s = $pdo->prepare("SELECT * FROM t WHERE id = ?"); for ($i=0;$i<4;$i++) $s->execute([$i]); echo inspector_trigger() ? "trig" : "no";'
    );
    $dumpN1 = ($dumpBin && count($rN1['files']) === 1)
        ? shell_exec(escapeshellarg($dumpBin) . ' ' . escapeshellarg($rN1['files'][0]) . ' --summary')
        : '';
    echo "5_n1_manual: files=" . count($rN1['files']) . " " . $rN1['out'] . " summary=" . (str_contains((string)$dumpN1, 'Trigger:  manual, n_plus_one') ? 'yes' : 'no') . "\n";

    // 6. Head sample_rate=0 suppresses all normal requests
    $rZero = runCase($extPath, $tmpDir,
        ['inspector.sample_rate' => '0'],
        ['REQUEST_URI' => '/zero'],
        'echo (inspector_status()["recording"] ? "rec" : "skip") . ":" . (inspector_trigger() ? "t" : "f");'
    );
    echo "6_sample0: files=" . count($rZero['files']) . " " . $rZero['out'] . "\n";

    // 7. Explicit trigger_mode=conditional without tail rules supports standalone inspector_trigger()
    $rCondClean = runCase($extPath, $tmpDir,
        ['inspector.trigger_mode' => 'conditional'],
        ['REQUEST_URI' => '/cond-clean'],
        'echo inspector_status()["recording"] ? "rec" : "skip";'
    );
    echo "7_cond_clean: files=" . count($rCondClean['files']) . " " . $rCondClean['out'] . "\n";

    $rCondMan = runCase($extPath, $tmpDir,
        ['inspector.trigger_mode' => 'conditional'],
        ['REQUEST_URI' => '/cond-man'],
        'echo (inspector_trigger() ? "trig" : "no") . ":" . inspector_status()["trigger_flags"];'
    );
    echo "7_cond_man: files=" . count($rCondMan['files']) . " " . $rCondMan['out'] . "\n";

    // 8. Query value containing '?' + literal '*' in excluded URI path
    $rQMark = runCase($extPath, $tmpDir,
        ['inspector.trigger_query' => 'prof'],
        ['REQUEST_URI' => '/return?prof=1&next=/home?tab=1'],
        'echo inspector_status()["head_triggered"] ? "ok" : "no";'
    );
    echo "8_qmark: files=" . count($rQMark['files']) . " " . $rQMark['out'] . "\n";

    $rStar = runCase($extPath, $tmpDir,
        ['inspector.exclude_uris' => '/assets/*'],
        ['REQUEST_URI' => '/assets/*all'],
        'echo inspector_status()["excluded_by_uri"] ? "excl" : "ok";'
    );
    echo "8_star: files=" . count($rStar['files']) . " " . $rStar['out'] . "\n";
} finally {
    foreach (glob($tmpDir . '/*.itrace') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($tmpDir);
}
?>
--EXPECT--
1_miss: files=0 ["on_demand",false,false]
1_wrong: files=0 skip
1_hdr: files=1 [true,true,["manual"]]
1_qry: files=1 ok
1_ck: files=1 ok
2_excl: files=0 skip:excl
2_incl_miss: files=0 skip
2_incl_hit: files=1 rec
3_fast: files=0 conditional
3_slow: files=1 trigger_slow=yes
4_supp_err: files=0
4_act_err: files=1 trigger_err=yes
5_n1_manual: files=1 trig summary=yes
6_sample0: files=0 skip:f
7_cond_clean: files=0 rec
7_cond_man: files=1 trig:1
8_qmark: files=1 ok
8_star: files=0 excl
