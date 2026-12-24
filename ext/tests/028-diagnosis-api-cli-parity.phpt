--TEST--
Inspector CK18.2: daemon GET /api/traces/{id}/diagnosis and CLI inspector-dump --insights parity
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/pdo.so') || !file_exists($extDir . '/pdo_sqlite.so')) {
    die('skip pdo_sqlite extension not available in ' . $extDir);
}
$daemon = realpath(__DIR__ . '/../../build/daemon/inspectord');
if (!$daemon || !is_executable($daemon)) {
    die('skip inspectord binary not built');
}
$cli = realpath(__DIR__ . '/../../build/cli/inspector-dump');
if (!$cli || !is_executable($cli)) {
    die('skip inspector-dump binary not built');
}
if (!function_exists('proc_open')) {
    die('skip proc_open unavailable');
}
?>
--FILE--
<?php
declare(strict_types=1);

$daemonBin = realpath(__DIR__ . '/../../build/daemon/inspectord');
$cliBin = realpath(__DIR__ . '/../../build/cli/inspector-dump');
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$extDir = PHP_EXTENSION_DIR;

$baseDir = sys_get_temp_dir() . '/inspector_ck182_phpt_' . getmypid();
$sock = $baseDir . '/inspector.sock';
$db = $baseDir . '/inspector.db';
$cleanDir = $baseDir . '/clean';
$richDir = $baseDir . '/rich';
@mkdir($cleanDir, 0777, true);
@mkdir($richDir, 0777, true);

// Reserve a free ephemeral TCP port for inspectord HTTP API.
$probeSrv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if (!$probeSrv) {
    echo "FAIL: unable to bind ephemeral port: $errstr\n";
    exit(1);
}
$localName = stream_socket_get_name($probeSrv, false);
$port = (int) substr($localName, strrpos($localName, ':') + 1);
fclose($probeSrv);

$cleanScript = $baseDir . '/clean.php';
file_put_contents($cleanScript, <<<'PHP'
<?php
function noopWork(): int { return 1 + 1; }
noopWork();
PHP
);

$richScript = $baseDir . '/rich.php';
file_put_contents($richScript, <<<'PHP'
<?php
function loadOrders(PDO $pdo): int {
    $stmt = $pdo->prepare('SELECT id, note FROM orders WHERE id = ?');
    $count = 0;
    for ($i = 1; $i <= 5; $i++) {
        $stmt->execute([$i]);
        if ($stmt->fetch(PDO::FETCH_ASSOC)) {
            $count++;
        }
    }
    return $count;
}

function brokenQuery(PDO $pdo): void {
    try {
        $pdo->query('SELECT * FROM missing_ck182_table');
    } catch (Throwable $e) {
    }
}

function retainMemory(): void {
    $GLOBALS['retained_ck182'] = str_repeat('M', 5 * 1024 * 1024);
}

$pdo = new PDO('sqlite::memory:');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->exec('CREATE TABLE orders (id INTEGER PRIMARY KEY, note TEXT)');
for ($i = 1; $i <= 5; $i++) {
    $pdo->exec("INSERT INTO orders VALUES ($i, 'row-$i')");
}

loadOrders($pdo);
brokenQuery($pdo);
retainMemory();
PHP
);

$httpGet = static function (int $port, string $path): array {
    $fp = @stream_socket_client("tcp://127.0.0.1:$port", $errno, $errstr, 2.0);
    if (!$fp) {
        return [0, ''];
    }
    stream_set_timeout($fp, 2);
    fwrite($fp, "GET $path HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n");
    $raw = stream_get_contents($fp);
    fclose($fp);
    if ($raw === false || !str_contains($raw, "\r\n\r\n")) {
        return [0, ''];
    }
    [$hdr, $body] = explode("\r\n\r\n", $raw, 2);
    $status = 0;
    if (preg_match('/^HTTP\/\S+\s+(\d{3})\b/', $hdr, $m)) {
        $status = (int) $m[1];
    }
    return [$status, $body];
};

$proc = null;
$pipes = [];
$failed = false;

try {
    $proc = proc_open(
        [$daemonBin, '--socket', $sock, '--db', $db, '--http', "127.0.0.1:$port", '--quiet'],
        [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
        $pipes
    );
    if (!is_resource($proc)) {
        throw new RuntimeException('unable to start inspectord');
    }

    // Wait for both Unix socket and HTTP /api/health to be ready (bounded 3s).
    $ready = false;
    for ($i = 0; $i < 150; $i++) {
        if (file_exists($sock)) {
            [$st, $body] = $httpGet($port, '/api/health');
            if ($st === 200 && str_contains($body, '"status":"ok"')) {
                $ready = true;
                break;
            }
        }
        usleep(20000);
    }
    echo 'daemon_ready=' . ($ready ? 'yes' : 'no') . "\n";

    $runPhp = static function (string $script, string $traceDir, int $memEnabled) use ($extDir, $extPath, $sock): string {
        $cmd = sprintf(
            '%s -n -d extension=%s -d extension=%s -d extension=%s ' .
            '-d inspector.enabled=1 -d inspector.mode=always_on -d inspector.memory_enabled=%d ' .
            '-d inspector.trace_dir=%s -d inspector.socket=%s -d inspector.socket_timeout_ms=500 %s 2>&1',
            escapeshellarg(PHP_BINARY),
            escapeshellarg($extDir . '/pdo.so'),
            escapeshellarg($extDir . '/pdo_sqlite.so'),
            escapeshellarg($extPath),
            $memEnabled,
            escapeshellarg($traceDir),
            escapeshellarg($sock),
            escapeshellarg($script)
        );
        exec($cmd, $out, $rc);
        if ($rc !== 0) {
            throw new RuntimeException("CHILD_FAIL rc=$rc out=" . implode("\n", $out));
        }
        $files = glob($traceDir . '/trace_*.itrace');
        if (empty($files)) {
            throw new RuntimeException("NO_TRACE in $traceDir");
        }
        return $files[0];
    };

    $cleanTrace = $runPhp($cleanScript, $cleanDir, 0);
    $richTrace = $runPhp($richScript, $richDir, 1);

    // Wait until both traces are ingested by inspectord (bounded 3s).
    $ingested = false;
    for ($i = 0; $i < 150; $i++) {
        [$st, $body] = $httpGet($port, '/api/health');
        if ($st === 200) {
            $h = json_decode($body, true);
            if (is_array($h) && ($h['traces'] ?? 0) >= 2) {
                $ingested = true;
                break;
            }
        }
        usleep(20000);
    }
    echo 'ingested_two=' . ($ingested ? 'yes' : 'no') . "\n";

    // Map ingested trace IDs by URI so order never depends on timing.
    [$stList, $listBody] = $httpGet($port, '/api/traces?limit=10');
    $listData = json_decode($listBody, true);
    $cleanId = 0;
    $richId = 0;
    foreach ($listData['traces'] ?? [] as $row) {
        if (($row['uri'] ?? '') === $cleanScript) {
            $cleanId = (int) $row['id'];
        } elseif (($row['uri'] ?? '') === $richScript) {
            $richId = (int) $row['id'];
        }
    }
    echo 'mapped_ids=' . ($cleanId > 0 && $richId > 0 ? 'yes' : 'no') . "\n";

    $runCli = static function (array $args) use ($cliBin): array {
        $cmd = escapeshellarg($cliBin);
        foreach ($args as $a) {
            $cmd .= ' ' . escapeshellarg($a);
        }
        $out = [];
        exec($cmd . ' 2>&1', $out, $rc);
        return [$rc, implode("\n", $out)];
    };

    // 1. Clean trace API/CLI JSON parity + text check.
    [$stClean, $apiCleanBody] = $httpGet($port, "/api/traces/$cleanId/diagnosis");
    [$rcCleanJson, $cliCleanJson] = $runCli([$cleanTrace, '--insights', '--json']);
    [$rcCleanTxt, $cliCleanTxt] = $runCli([$cleanTrace, '--insights']);

    $apiClean = json_decode($apiCleanBody, true);
    $cliClean = json_decode($cliCleanJson, true);
    echo 'clean_http_200=' . ($stClean === 200 ? 'yes' : 'no') . "\n";
    echo 'clean_cli_rc=' . ($rcCleanJson === 0 && $rcCleanTxt === 0 ? 'yes' : 'no') . "\n";
    echo 'clean_parity=' . (is_array($apiClean) && $apiClean === $cliClean ? 'yes' : 'no') . "\n";
    echo 'clean_none=' . (($apiClean['summary']['primary_bottleneck'] ?? '') === 'none' &&
        ($apiClean['diagnostics'] ?? null) === [] &&
        str_contains($cliCleanTxt, 'Diagnostics: none') ? 'yes' : 'no') . "\n";

    // 2. Rich trace API/CLI JSON parity (N+1 + SQL error + memory hotspot) + text + combined flags.
    [$stRich, $apiRichBody] = $httpGet($port, "/api/traces/$richId/diagnosis");
    [$rcRichJson, $cliRichJson] = $runCli([$richTrace, '--json', '--insights']);
    [$rcRichTxt, $cliRichTxt] = $runCli([$richTrace, '--summary', '--insights']);

    $apiRich = json_decode($apiRichBody, true);
    $cliRich = json_decode($cliRichJson, true);
    $rules = array_map(static fn(array $d): string => (string) ($d['rule_id'] ?? ''), $apiRich['diagnostics'] ?? []);
    echo 'rich_http_200=' . ($stRich === 200 ? 'yes' : 'no') . "\n";
    echo 'rich_cli_rc=' . ($rcRichJson === 0 && $rcRichTxt === 0 ? 'yes' : 'no') . "\n";
    echo 'rich_parity=' . (is_array($apiRich) && $apiRich === $cliRich ? 'yes' : 'no') . "\n";
    echo 'rich_rules=' . (in_array('db.n_plus_one', $rules, true) &&
        in_array('db.sql_error', $rules, true) &&
        in_array('mem.hotspot', $rules, true) ? 'yes' : 'no') . "\n";
    echo 'rich_text=' . (str_contains($cliRichTxt, 'Trace v4') &&
        str_contains($cliRichTxt, 'Insights:') &&
        str_contains($cliRichTxt, 'db.n_plus_one') &&
        str_contains($cliRichTxt, 'db.sql_error') &&
        str_contains($cliRichTxt, 'mem.hotspot') ? 'yes' : 'no') . "\n";

    // 3. Compare Insights (rich -> clean): db.n_plus_one & db.sql_error fixed, mem.hotspot incomplete (mem=1 -> mem=0).
    [$stCmp, $apiCmpBody] = $httpGet($port, "/api/compare?base=$richId&target=$cleanId");
    [$rcCmpCli, $cliCmpTxt] = $runCli([$richTrace, '--compare', $cleanTrace]);
    $apiCmp = json_decode($apiCmpBody, true);
    $cmpIns = $apiCmp['insights'] ?? [];
    $byRule = [];
    foreach ($cmpIns['items'] ?? [] as $it) {
        $byRule[(string) ($it['rule_id'] ?? '')] = (string) ($it['status'] ?? '');
    }
    echo 'cmp_insights_api=' . ($stCmp === 200 &&
        ($byRule['db.n_plus_one'] ?? '') === 'fixed' &&
        ($byRule['db.sql_error'] ?? '') === 'fixed' &&
        ($byRule['mem.hotspot'] ?? '') === 'incomplete' ? 'yes' : 'no') . "\n";
    echo 'cmp_insights_cli=' . ($rcCmpCli === 0 &&
        str_contains($cliCmpTxt, 'Insights:') &&
        str_contains($cliCmpTxt, 'Insights Diff:') &&
        str_contains($cliCmpTxt, 'db.n_plus_one') &&
        str_contains($cliCmpTxt, 'incomplete') ? 'yes' : 'no') . "\n";

    // 4. Error handling: CLI --json guards and HTTP error status codes.
    [$rcJsonOnly] = $runCli([$richTrace, '--json']);
    [$rcJsonMixed] = $runCli([$richTrace, '--summary', '--insights', '--json']);
    [$st404] = $httpGet($port, '/api/traces/999999/diagnosis');
    [$st400] = $httpGet($port, '/api/traces/notanid/diagnosis');
    [$stSub404] = $httpGet($port, "/api/traces/$richId/unknown");
    echo 'cli_json_guards=' . ($rcJsonOnly !== 0 && $rcJsonMixed !== 0 ? 'yes' : 'no') . "\n";
    echo 'http_errors=' . ($st404 === 404 && $st400 === 400 && $stSub404 === 404 ? 'yes' : 'no') . "\n";
} catch (Throwable $e) {
    echo 'FAIL: ' . $e->getMessage() . "\n";
    $failed = true;
} finally {
    if (is_resource($proc)) {
        proc_terminate($proc, 15);
        foreach ($pipes as $p) {
            if (is_resource($p)) {
                fclose($p);
            }
        }
        proc_close($proc);
    }
    foreach ([$cleanDir, $richDir] as $d) {
        foreach (glob($d . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($d);
    }
    foreach ([$sock, $sock . '.lock', $db, $db . '-wal', $db . '-shm', $cleanScript, $richScript] as $f) {
        @unlink($f);
    }
    @rmdir($baseDir);
}
if ($failed) {
    exit(1);
}
?>
--EXPECT--
daemon_ready=yes
ingested_two=yes
mapped_ids=yes
clean_http_200=yes
clean_cli_rc=yes
clean_parity=yes
clean_none=yes
rich_http_200=yes
rich_cli_rc=yes
rich_parity=yes
rich_rules=yes
rich_text=yes
cmp_insights_api=yes
cmp_insights_cli=yes
cli_json_guards=yes
http_errors=yes
