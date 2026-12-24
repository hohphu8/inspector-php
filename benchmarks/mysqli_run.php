<?php
declare(strict_types=1);

/**
 * CK17 Real-Database MySQLi Instrumentation Verification Harness.
 *
 * Spins up an isolated ephemeral MariaDB/MySQL instance in /tmp (or connects to
 * an existing server via INSPECTOR_MYSQLI_SOCKET / INSPECTOR_MYSQLI_HOST),
 * launches inspectord, runs PHP 8.4 scripts with inspector.so across all CK17
 * scenarios, and verifies PHP API, .itrace v4, daemon HTTP API, Compare,
 * Chrome Trace, and CLI inspector-dump output.
 */

$root = realpath(__DIR__ . '/..');
$extPath = $root . '/ext/modules/inspector.so';
$daemonBin = getenv('INSPECTOR_DAEMON_BIN') ?: ($root . '/build/daemon/inspectord');
$cliBin = $root . '/build/cli/inspector-dump';

foreach ([$extPath, $daemonBin, $cliBin] as $reqFile) {
    if (!file_exists($reqFile)) {
        fwrite(STDERR, "Missing build artifact: {$reqFile}. Run `make all` first.\n");
        exit(1);
    }
}

if (!extension_loaded('mysqli')) {
    fwrite(STDERR, "PHP mysqli extension is not loaded in " . PHP_BINARY . ".\n");
    exit(1);
}

function findBinary(array $candidates): ?string {
    $extraDirs = ['/usr/sbin', '/usr/local/sbin', '/usr/bin', '/usr/local/bin'];
    $pathDirs = array_filter(explode(':', (string)getenv('PATH')));
    $dirs = array_values(array_unique(array_merge($pathDirs, $extraDirs)));
    foreach ($candidates as $name) {
        if (str_contains($name, '/') && is_executable($name)) {
            return $name;
        }
        foreach ($dirs as $dir) {
            $full = rtrim($dir, '/') . '/' . $name;
            if (is_executable($full)) {
                return $full;
            }
        }
    }
    return null;
}

function getFreePort(): int {
    $sock = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    if (!$sock) {
        throw new RuntimeException("Failed to allocate port: {$errstr}");
    }
    $name = stream_socket_get_name($sock, false);
    fclose($sock);
    $parts = explode(':', $name);
    return (int)end($parts);
}

function httpGetJson(string $url): array {
    $ctx = stream_context_create(['http' => ['timeout' => 5, 'ignore_errors' => true]]);
    $body = @file_get_contents($url, false, $ctx);
    if ($body === false) {
        throw new RuntimeException("HTTP GET failed: {$url}");
    }
    $decoded = json_decode($body, true);
    if (!is_array($decoded)) {
        throw new RuntimeException("Invalid JSON from {$url}: " . substr($body, 0, 200));
    }
    return $decoded;
}

function waitForDaemon(string $baseUrl, int $expectedTraces): void {
    for ($i = 0; $i < 200; $i++) {
        try {
            $h = httpGetJson($baseUrl . '/api/health');
            if (($h['status'] ?? '') === 'ok' && (int)($h['traces'] ?? 0) >= $expectedTraces) {
                return;
            }
        } catch (Throwable $e) {
            // keep polling
        }
        usleep(25000);
    }
    throw new RuntimeException("Timed out waiting for daemon at {$baseUrl} (expected >= {$expectedTraces} traces)");
}

function rmTree(string $dir): void {
    if (!is_dir($dir)) {
        return;
    }
    $items = scandir($dir);
    if (!is_array($items)) {
        return;
    }
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $p = $dir . '/' . $item;
        if (is_link($p) || is_file($p)) {
            @unlink($p);
        } elseif (is_dir($p)) {
            rmTree($p);
        }
    }
    @rmdir($dir);
}

function stopProc($proc, array $pipes = []): void {
    foreach ($pipes as $p) {
        if (is_resource($p)) {
            @fclose($p);
        }
    }
    if (!is_resource($proc)) {
        return;
    }
    $st = proc_get_status($proc);
    if ($st['running']) {
        @proc_terminate($proc, 15);
        for ($i = 0; $i < 60; $i++) {
            $st = proc_get_status($proc);
            if (!$st['running']) {
                break;
            }
            usleep(50000);
        }
        if ($st['running']) {
            @proc_terminate($proc, 9);
        }
    }
    @proc_close($proc);
}

function assertEq($actual, $expected, string $label): void {
    if ($actual !== $expected) {
        throw new RuntimeException(
            "ASSERT FAIL [{$label}]: expected=" . json_encode($expected) . " actual=" . json_encode($actual)
        );
    }
}

function assertTrue(bool $cond, string $label): void {
    if (!$cond) {
        throw new RuntimeException("ASSERT FAIL [{$label}]");
    }
}

$tmpDir = sys_get_temp_dir() . '/inspector_mysqli_test_' . bin2hex(random_bytes(8));
if (!mkdir($tmpDir, 0700)) {
    throw new RuntimeException('Could not create an isolated test directory');
}
$admin = null;
$createdDb = false;

$dbProc = null;
$dbPipes = [];
$daemonProc = null;
$daemonPipes = [];

try {
    $dbSocket = getenv('INSPECTOR_MYSQLI_SOCKET') ?: '';
    $dbHost = getenv('INSPECTOR_MYSQLI_HOST') ?: 'localhost';
    $dbPort = (int)(getenv('INSPECTOR_MYSQLI_PORT') ?: 3306);
    $dbUser = getenv('INSPECTOR_MYSQLI_USER') ?: 'root';
    $dbPass = getenv('INSPECTOR_MYSQLI_PASS') ?: '';
    $dbName = getenv('INSPECTOR_MYSQLI_DB') ?: 'inspector_ck17_' . bin2hex(random_bytes(8));
    if (!preg_match('/\A[a-zA-Z0-9_]{1,64}\z/', $dbName)) {
        throw new RuntimeException('Expected a new database name with 1–64 letters, digits or underscores');
    }

    if ($dbSocket === '' && !getenv('INSPECTOR_MYSQLI_HOST')) {
        $envBin = getenv('INSPECTOR_MARIADBD') ?: '';
        $mariadbd = findBinary(array_filter([$envBin, 'mariadbd', 'mysqld']));
        $installDb = findBinary(['mariadb-install-db', 'mysql_install_db']);
        if ($mariadbd === null) {
            fwrite(
                STDERR,
                "MariaDB/MySQL server binary (mariadbd/mysqld) not found.\n" .
                "Install it with: sudo apt-get update && sudo apt-get install -y mariadb-server\n" .
                "Or point INSPECTOR_MYSQLI_SOCKET / INSPECTOR_MYSQLI_HOST to a running server.\n"
            );
            exit(1);
        }

        $dataDir = $tmpDir . '/datadir';
        $dbSocket = $tmpDir . '/mysql.sock';
        $dbPid = $tmpDir . '/mysql.pid';
        $dbErr = $tmpDir . '/mysql.err';
        @mkdir($dataDir, 0777, true);

        echo "Initializing ephemeral MariaDB/MySQL datadir in {$dataDir}...\n";
        if ($installDb !== null) {
            $initCmd = sprintf(
                '%s --no-defaults --datadir=%s --auth-root-authentication-method=normal --skip-test-db 2>&1',
                escapeshellarg($installDb),
                escapeshellarg($dataDir)
            );
            exec($initCmd, $initOut, $initRc);
            if ($initRc !== 0) {
                // Fallback for older mysql_install_db without --auth-root-authentication-method.
                $initCmd2 = sprintf(
                    '%s --no-defaults --datadir=%s 2>&1',
                    escapeshellarg($installDb),
                    escapeshellarg($dataDir)
                );
                exec($initCmd2, $initOut2, $initRc2);
                if ($initRc2 !== 0) {
                    throw new RuntimeException("mariadb-install-db failed:\n" . implode("\n", $initOut) . "\n" . implode("\n", $initOut2));
                }
            }
        } else {
            // MySQL 8 mysqld --initialize-insecure
            $initCmd = sprintf(
                '%s --no-defaults --initialize-insecure --datadir=%s 2>&1',
                escapeshellarg($mariadbd),
                escapeshellarg($dataDir)
            );
            exec($initCmd, $initOut, $initRc);
            if ($initRc !== 0) {
                throw new RuntimeException("mysqld --initialize-insecure failed:\n" . implode("\n", $initOut));
            }
        }

        $cmd = [
            $mariadbd,
            '--no-defaults',
            '--datadir=' . $dataDir,
            '--socket=' . $dbSocket,
            '--pid-file=' . $dbPid,
            '--log-error=' . $dbErr,
            '--skip-networking',
            '--skip-grant-tables',
            '--innodb-buffer-pool-size=32M',
            '--innodb-log-file-size=8M',
        ];
        $dbProc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $dbPipes);
        if (!is_resource($dbProc)) {
            throw new RuntimeException('Failed to start mariadbd');
        }
        fclose($dbPipes[0]);
        stream_set_blocking($dbPipes[1], false);
        stream_set_blocking($dbPipes[2], false);

        $ready = false;
        for ($i = 0; $i < 200; $i++) {
            if (file_exists($dbSocket)) {
                try {
                    mysqli_report(MYSQLI_REPORT_OFF);
                    $probe = @new mysqli('localhost', 'root', '', '', 0, $dbSocket);
                    if ($probe && !$probe->connect_errno) {
                        $probe->close();
                        $ready = true;
                        break;
                    }
                } catch (Throwable $e) {
                }
            }
            $st = proc_get_status($dbProc);
            if (!$st['running']) {
                $errLog = file_exists($dbErr) ? file_get_contents($dbErr) : '';
                throw new RuntimeException("mariadbd exited early:\n{$errLog}");
            }
            usleep(50000);
        }
        if (!$ready) {
            $errLog = file_exists($dbErr) ? file_get_contents($dbErr) : '';
            throw new RuntimeException("Timed out waiting for mariadbd socket {$dbSocket}:\n{$errLog}");
        }
        echo "Ephemeral MariaDB ready at {$dbSocket}\n";
    }

    // Bootstrap schema.
    mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    $admin = new mysqli($dbHost, $dbUser, $dbPass, '', $dbPort, $dbSocket ?: null);
    // Fail on collision before touching any existing schema.
    $admin->query("CREATE DATABASE `{$dbName}`");
    $createdDb = true;
    $admin->select_db($dbName);
    $admin->query('CREATE TABLE users (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL)');
    $admin->query('CREATE TABLE posts (id INT PRIMARY KEY, title VARCHAR(128) NOT NULL)');
    $admin->query('CREATE TABLE comments (id INT PRIMARY KEY, post_id INT NOT NULL, body VARCHAR(128) NOT NULL)');
    $admin->query("INSERT INTO users VALUES (1, 'Alice'), (2, 'Bob'), (3, 'Charlie')");
    $admin->query("INSERT INTO posts VALUES (1, 'First'), (2, 'Second'), (3, 'Third'), (4, 'Fourth'), (5, 'Fifth')");
    $admin->query("INSERT INTO comments VALUES (1, 1, 'c1'), (2, 2, 'c2'), (3, 3, 'c3'), (4, 4, 'c4'), (5, 5, 'c5')");

    // Start inspectord.
    $httpPort = getFreePort();
    $baseUrl = "http://127.0.0.1:{$httpPort}";
    $daemonSock = $tmpDir . '/inspectord.sock';
    $daemonDb = $tmpDir . '/inspectord.db';
    $daemonProc = proc_open(
        [$daemonBin, '--socket', $daemonSock, '--db', $daemonDb, '--http', "127.0.0.1:{$httpPort}", '--ui-dir', $root . '/ui'],
        [0 => ['pipe', 'r'], 1 => ['file', $tmpDir . '/daemon.log', 'w'], 2 => ['file', $tmpDir . '/daemon.log', 'a']],
        $daemonPipes
    );
    if (!is_resource($daemonProc)) {
        throw new RuntimeException('Failed to start inspectord');
    }
    fclose($daemonPipes[0]);
    waitForDaemon($baseUrl, 0);

    // Helper to execute a PHP scenario with inspector.so + mysqli + pdo_mysql.
    $traceSeq = 0;
    $traceFiles = [];
    $extDir = PHP_EXTENSION_DIR;

    $runScenario = function (
        string $name,
        string $code,
        string $mode = 'always_on',
        int $memEnabled = 0,
        int $bufCap = 4096,
        bool $loadPdoMysql = false
    ) use ($extPath, $extDir, $tmpDir, $daemonSock, $baseUrl, $dbHost, $dbPort, $dbUser, $dbPass, $dbName, $dbSocket, &$traceSeq, &$traceFiles): array {
        $traceSeq++;
        $caseDir = $tmpDir . '/case_' . $traceSeq . '_' . $name;
        $traceDir = $caseDir . '/traces';
        @mkdir($traceDir, 0777, true);
        $script = $caseDir . '/run.php';

        $preamble = sprintf(
            "<?php\ndeclare(strict_types=1);\n" .
            "\$DB_HOST = %s; \$DB_PORT = %d; \$DB_USER = %s; \$DB_PASS = getenv('INSPECTOR_MYSQLI_PASS') ?: ''; \$DB_NAME = %s; \$DB_SOCK = %s;\n" .
            "\$connectMysqli = fn(): mysqli => new mysqli(\$DB_HOST, \$DB_USER, \$DB_PASS, \$DB_NAME, \$DB_PORT, \$DB_SOCK ?: null);\n",
            var_export($dbHost, true),
            $dbPort,
            var_export($dbUser, true),
            var_export($dbName, true),
            var_export($dbSocket, true)
        );
        file_put_contents($script, $preamble . $code);

        $args = [escapeshellarg(PHP_BINARY), '-n'];
        if (file_exists($extDir . '/mysqlnd.so')) {
            $args[] = '-d ' . escapeshellarg('extension=' . $extDir . '/mysqlnd.so');
        }
        if (file_exists($extDir . '/mysqli.so')) {
            $args[] = '-d ' . escapeshellarg('extension=' . $extDir . '/mysqli.so');
        }
        if ($loadPdoMysql) {
            if (file_exists($extDir . '/pdo.so')) {
                $args[] = '-d ' . escapeshellarg('extension=' . $extDir . '/pdo.so');
            }
            if (file_exists($extDir . '/pdo_mysql.so')) {
                $args[] = '-d ' . escapeshellarg('extension=' . $extDir . '/pdo_mysql.so');
            }
        }
        $args[] = '-d ' . escapeshellarg('extension=' . $extPath);
        $args[] = '-d inspector.enabled=1';
        $args[] = '-d ' . escapeshellarg('inspector.mode=' . $mode);
        $args[] = '-d ' . escapeshellarg('inspector.memory_enabled=' . $memEnabled);
        $args[] = '-d ' . escapeshellarg('inspector.buffer_capacity=' . $bufCap);
        $args[] = '-d ' . escapeshellarg('inspector.trace_dir=' . $traceDir);
        $args[] = '-d ' . escapeshellarg('inspector.socket=' . $daemonSock);
        $args[] = '-d inspector.socket_timeout_ms=500';
        $args[] = escapeshellarg($script);

        $out = [];
        $rc = 0;
        exec(implode(' ', $args) . ' 2>&1', $out, $rc);
        if ($rc !== 0) {
            throw new RuntimeException("Scenario {$name} failed (rc={$rc}):\n" . implode("\n", $out));
        }

        waitForDaemon($baseUrl, $traceSeq);
        $files = glob($traceDir . '/trace_*.itrace');
        assertTrue(!empty($files), "{$name}: .itrace file written");
        $traceFiles[$traceSeq] = $files[0];

        $detail = httpGetJson("{$baseUrl}/api/traces/{$traceSeq}");
        $stdout = implode("\n", $out);
        $phpJson = json_decode($stdout, true);
        return ['id' => $traceSeq, 'file' => $files[0], 'detail' => $detail, 'php' => $phpJson, 'stdout' => $stdout];
    };

    // 1. OOP direct + execute_query (no double-count) + multi_query + prepare/execute (no bind leakage)
    $c1 = $runScenario('oop_all', <<<'PHP'
$db = $connectMysqli();
$r = $db->query("SELECT id, name FROM users WHERE id = 1");
$r->free();

$db->real_query("SELECT id FROM users WHERE id = 2");
$rr = $db->store_result();
$rr->free();

$eq = $db->execute_query("SELECT name FROM users WHERE id = ?", [1]);
$eq->free();

$db->multi_query("SELECT 1 AS a; SELECT 2 AS b");
do {
    if ($mr = $db->store_result()) {
        $mr->free();
    }
} while ($db->more_results() && $db->next_result());

$stmt = $db->prepare("SELECT name FROM users WHERE id = ? AND name != ?");
$id = 1;
$secret = 'SECRET_BIND_VAL_999';
$stmt->bind_param('is', $id, $secret);
$stmt->execute();
$stmt->get_result()->free();
$stmt->close();
$db->close();
echo json_encode(inspector_queries());
PHP);

    $q1 = $c1['detail']['queries'];
    assertEq(count($q1), 5, 'oop_all query count (execute_query must not double-count, multi_query is 1 batch)');
    assertEq(array_column($q1, 'driver'), ['mysqli', 'mysqli', 'mysqli', 'mysqli', 'mysqli'], 'oop_all all mysqli');
    assertEq(array_column($q1, 'op'), ['query', 'real_query', 'execute_query', 'multi_query', 'execute'], 'oop_all ops');
    assertEq($q1[3]['sql'], 'SELECT 1 AS a; SELECT 2 AS b', 'multi_query preserves batch SQL');
    assertTrue(!str_contains(json_encode($c1['detail']), 'SECRET_BIND_VAL_999'), 'bound param never leaked');
    assertEq($c1['php'][2]['driver'], 'mysqli', 'PHP API driver=mysqli');
    assertEq($c1['php'][2]['op'], 'execute_query', 'PHP API op=execute_query');
    echo "PASS [1/10] OOP query, real_query, execute_query (no double-count), multi_query, prepare+execute (no bind leakage)\n";

    // 2. Procedural mysqli_* + stmt_init + stmt_prepare + stmt_execute + mysqli_execute alias + close
    $c2 = $runScenario('proc_all', <<<'PHP'
$db = mysqli_connect($DB_HOST, $DB_USER, $DB_PASS, $DB_NAME, $DB_PORT, $DB_SOCK ?: null);
$r = mysqli_query($db, "SELECT 10 AS p1");
mysqli_free_result($r);

mysqli_real_query($db, "SELECT 20 AS p2");
$r2 = mysqli_store_result($db);
mysqli_free_result($r2);

$r3 = mysqli_execute_query($db, "SELECT name FROM users WHERE id = ?", [2]);
mysqli_free_result($r3);

mysqli_multi_query($db, "SELECT 30; SELECT 40");
do {
    if ($mr = mysqli_store_result($db)) {
        mysqli_free_result($mr);
    }
} while (mysqli_more_results($db) && mysqli_next_result($db));

$s1 = mysqli_prepare($db, "SELECT id FROM users WHERE id = ?");
mysqli_stmt_execute($s1, [1]);
mysqli_stmt_get_result($s1)->free();
mysqli_stmt_close($s1);

$s2 = mysqli_stmt_init($db);
mysqli_stmt_prepare($s2, "SELECT name FROM users WHERE id = ?");
mysqli_execute($s2, [2]); // legacy alias for mysqli_stmt_execute
mysqli_stmt_get_result($s2)->free();
mysqli_stmt_close($s2);

mysqli_close($db);
echo json_encode(inspector_queries());
PHP);

    $q2 = $c2['detail']['queries'];
    assertEq(count($q2), 6, 'proc_all query count');
    assertEq(array_column($q2, 'driver'), array_fill(0, 6, 'mysqli'), 'proc_all driver=mysqli');
    assertEq(array_column($q2, 'op'), ['query', 'real_query', 'execute_query', 'multi_query', 'execute', 'execute'], 'proc_all ops');
    echo "PASS [2/10] Procedural mysqli_query, real_query, execute_query, multi_query, prepare, stmt_init+prepare, stmt_execute & mysqli_execute alias\n";

    // 3. Interleaved OOP & Procedural + re-prepare + close + handle reuse + mysqli_stmt::__construct
    $c3 = $runScenario('lifecycle_interleaved', <<<'PHP'
mysqli_report(MYSQLI_REPORT_OFF);
$db = $connectMysqli();

// Interleaved OOP + procedural on same stmt + re-prepare
$stmt = mysqli_prepare($db, "SELECT 1 AS first_sql");
$stmt->execute();
$stmt->get_result()->free();

mysqli_stmt_prepare($stmt, "SELECT 2 AS second_sql");
mysqli_stmt_execute($stmt);
mysqli_stmt_get_result($stmt)->free();

// Failed re-prepare must record prepare error and clear stale SQL
$okBad = $stmt->prepare("SELECT * FROM no_such_table_reprep");
assert($okBad === false);
$stmt->close();
unset($stmt);

// Handle reuse after unset: new stmt must NOT inherit old SQL
$stmt2 = $db->stmt_init();
$stmt2->prepare("SELECT 3 AS reused_handle_sql");
$stmt2->execute();
$stmt2->get_result()->free();
$stmt2->close();
unset($stmt2);

// Constructor prepare: success + failure under MYSQLI_REPORT_OFF
$ctorOk = new mysqli_stmt($db, "SELECT 4 AS ctor_ok_sql");
$ctorOk->execute();
$ctorOk->get_result()->free();
$ctorOk->close();

$ctorBad = new mysqli_stmt($db, "SELECT * FROM ctor_missing_tbl");
unset($ctorBad);

// 1-arg mysqli_stmt constructor (no initial query), then prepare + execute twice
$ctorInit = new mysqli_stmt($db);
$ctorInit->prepare("SELECT 5 AS ctor_init_sql");
$ctorInit->execute();
$ctorInit->get_result()->free();
$ctorInit->execute();
$ctorInit->get_result()->free();
$ctorInit->close();

// MYSQLI_USE_RESULT recorded normally; MYSQLI_ASYNC skipped cleanly (deferred)
$unbuf = $db->query("SELECT 6 AS unbuffered_sql", MYSQLI_USE_RESULT);
while ($unbuf->fetch_row()) {}
$unbuf->free();

$db->query("SELECT 7 AS async_deferred_sql", MYSQLI_ASYNC);
$links = $errors = $reject = [$db];
while (mysqli_poll($links, $errors, $reject, 1) === 0) {
    $links = $errors = $reject = [$db];
}
$asyncRes = $db->reap_async_query();
if ($asyncRes instanceof mysqli_result) {
    $asyncRes->free();
}

// Numeric-string MYSQLI_ASYNC + Stringable direct query & re-prepare run from a weak-typed file
$weakFile = __DIR__ . '/weak_helper.php';
file_put_contents($weakFile, <<<'WEAK'
<?php
class SqlBox implements Stringable {
    public int $calls = 0;
    public function __construct(private string $sql) {}
    public function __toString(): string { ++$this->calls; return $this->sql; }
}
function runWeakChecks(mysqli $db): void {
    $db->query("SELECT 77 AS async_str_sql", (string)MYSQLI_ASYNC);
    $links = $errors = $reject = [$db];
    while (mysqli_poll($links, $errors, $reject, 1) === 0) {
        $links = $errors = $reject = [$db];
    }
    $asyncRes2 = $db->reap_async_query();
    if ($asyncRes2 instanceof mysqli_result) {
        $asyncRes2->free();
    }

    $box1 = new SqlBox("SELECT 101 AS stringable_direct");
    $db->query($box1)->free();
    assert($box1->calls === 1);
    $boxStmt = $db->prepare("SELECT 100 AS stringable_old");
    $box2 = new SqlBox("SELECT 102 AS stringable_reprep");
    $boxStmt->prepare($box2);
    assert($box2->calls === 1);
    $boxStmt->execute();
    $boxStmt->get_result()->free();
    $boxStmt->close();
}
WEAK);
require $weakFile;
runWeakChecks($db);

// Subclass overriding query() -> parent::query() must record strictly 1 query (no double-count)
class SubMysqli extends mysqli {
    public function query(string $query, int $result_mode = MYSQLI_STORE_RESULT): mysqli_result|bool {
        return parent::query($query, $result_mode);
    }
}
$sub = new SubMysqli($DB_HOST, $DB_USER, $DB_PASS, $DB_NAME, $DB_PORT, $DB_SOCK ?: null);
$subRes = $sub->query("SELECT 8 AS subclass_sql");
$subRes->free();
$sub->close();

$db->close();
echo json_encode(inspector_queries());
PHP);

    $q3 = $c3['detail']['queries'];
    assertEq(count($q3), 12, 'lifecycle_interleaved query count');
    assertEq($q3[0]['sql'], 'SELECT 1 AS first_sql', 'first stmt sql');
    assertEq($q3[1]['sql'], 'SELECT 2 AS second_sql', 're-prepared stmt sql');
    assertEq($q3[2]['op'], 'prepare', 'failed re-prepare recorded');
    assertEq($q3[2]['error'], true, 'failed re-prepare error=true');
    assertEq($q3[3]['sql'], 'SELECT 3 AS reused_handle_sql', 'reused handle gets fresh sql');
    assertEq($q3[4]['sql'], 'SELECT 4 AS ctor_ok_sql', 'mysqli_stmt::__construct sql');
    assertEq($q3[5]['op'], 'prepare', 'failed ctor prepare recorded');
    assertEq($q3[5]['error'], true, 'failed ctor prepare error=true');
    assertEq($q3[6]['sql'], 'SELECT 5 AS ctor_init_sql', '1-arg ctor + prepare + execute #1');
    assertEq($q3[7]['sql'], 'SELECT 5 AS ctor_init_sql', '1-arg ctor + prepare + execute #2');
    assertEq($q3[8]['sql'], 'SELECT 6 AS unbuffered_sql', 'MYSQLI_USE_RESULT recorded');
    assertEq($q3[9]['sql'], 'SELECT 101 AS stringable_direct', 'Stringable direct query captured');
    assertEq($q3[10]['sql'], 'SELECT 102 AS stringable_reprep', 'Stringable re-prepare updates SQL');
    assertEq($q3[11]['sql'], 'SELECT 8 AS subclass_sql', 'subclass parent::query recorded once (MYSQLI_ASYNC int+str skipped)');
    echo "PASS [3/10] Interleaved OOP/procedural, re-prepare, Stringable, close, handle reuse, ctor, subclass & MYSQLI_ASYNC skip\n";

    // 4. Error modes: MYSQLI_REPORT_OFF (false) vs MYSQLI_REPORT_STRICT (exception) for prepare & execute/query
    $c4 = $runScenario('errors_off_and_strict', <<<'PHP'
$db = $connectMysqli();

// MYSQLI_REPORT_OFF
mysqli_report(MYSQLI_REPORT_OFF);
$r1 = $db->query("SELECT * FROM missing_off_q");
assert($r1 === false);
$p1 = $db->prepare("SELECT * FROM missing_off_p");
assert($p1 === false);
$rq1 = $db->real_query("SELECT * FROM missing_off_rq");
assert($rq1 === false);
$eq1 = $db->execute_query("SELECT * FROM missing_off_eq");
assert($eq1 === false);
$mq1 = $db->multi_query("SELECT * FROM missing_off_mq");
assert($mq1 === false);
// Late multi_query error on 2nd statement under MYSQLI_REPORT_OFF
assert($db->multi_query("SELECT 1; SELECT * FROM missing_off_mq_late") === true);
$db->store_result()->free();
assert($db->more_results() === true);
assert(mysqli_next_result($db) === false);
assert($db->errno !== 0);
// Execute error (duplicate primary key)
$ins = $db->prepare("INSERT INTO users (id, name) VALUES (?, ?)");
$dupId = 1;
$dupName = 'Dup';
$ins->bind_param('is', $dupId, $dupName);
$ex1 = $ins->execute();
assert($ex1 === false);
$ins->close();

// MYSQLI_REPORT_STRICT
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
try { $db->query("SELECT * FROM missing_strict_q"); } catch (mysqli_sql_exception $e) {}
try { $db->prepare("SELECT * FROM missing_strict_p"); } catch (mysqli_sql_exception $e) {}
try { $db->real_query("SELECT * FROM missing_strict_rq"); } catch (mysqli_sql_exception $e) {}
try { $db->execute_query("SELECT * FROM missing_strict_eq"); } catch (mysqli_sql_exception $e) {}
try { $db->multi_query("SELECT * FROM missing_strict_mq"); } catch (mysqli_sql_exception $e) {}
// Late multi_query error on 2nd statement under MYSQLI_REPORT_STRICT
assert($db->multi_query("SELECT 1; SELECT * FROM missing_strict_mq_late") === true);
$db->store_result()->free();
try { $db->next_result(); } catch (mysqli_sql_exception $e) {}
try { new mysqli_stmt($db, "SELECT * FROM missing_strict_ctor"); } catch (mysqli_sql_exception $e) {}
$ins2 = $db->prepare("INSERT INTO users (id, name) VALUES (?, ?)");
try { $ins2->execute([1, 'DupStrict']); } catch (mysqli_sql_exception $e) {}
$ins2->close();

$db->close();
echo json_encode(inspector_queries());
PHP);

    $q4 = $c4['detail']['queries'];
    assertEq(count($q4), 15, 'errors_off_and_strict count');
    foreach ($q4 as $idx => $qr) {
        assertEq($qr['driver'], 'mysqli', "err[{$idx}] driver=mysqli");
        assertEq($qr['error'], true, "err[{$idx}] error=true");
    }
    assertEq(array_column($q4, 'op'), [
        'query', 'prepare', 'real_query', 'execute_query', 'multi_query', 'multi_query', 'execute',
        'query', 'prepare', 'real_query', 'execute_query', 'multi_query', 'multi_query', 'prepare', 'execute',
    ], 'errors_off_and_strict ops');
    echo "PASS [4/10] MYSQLI_REPORT_OFF and MYSQLI_REPORT_STRICT errors (including late multi_query next_result)\n";

    // 5. PDO (pdo_mysql) + MySQLi in the SAME request
    $c5 = $runScenario('pdo_and_mysqli_mixed', <<<'PHP'
$dsn = $DB_SOCK
    ? "mysql:unix_socket={$DB_SOCK};dbname={$DB_NAME}"
    : "mysql:host={$DB_HOST};port={$DB_PORT};dbname={$DB_NAME}";
$pdo = new PDO($dsn, $DB_USER, $DB_PASS, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$db = $connectMysqli();
foreach (['pdo', 'mysqli'] as $drv) {
    $drv === 'pdo' ? $pdo->query("SELECT id FROM users WHERE id = 1")->fetchAll() : $db->query("SELECT id FROM users WHERE id = 2")->free();
}
$ps = $pdo->prepare("SELECT name FROM users WHERE id = ?");
$ps->execute([2]);
$ps->fetchAll();

$db->query("SELECT id FROM posts WHERE id = 1")->free();
$db->execute_query("SELECT title FROM posts WHERE id = ?", [2])->free();
$db->close();

echo json_encode(inspector_queries());
PHP, 'always_on', 0, 4096, true);

    $q5 = $c5['detail']['queries'];
    assertEq(count($q5), 5, 'pdo_and_mysqli_mixed count');
    assertEq(array_column($q5, 'driver'), ['pdo', 'mysqli', 'pdo', 'mysqli', 'mysqli'], 'mixed PDO + MySQLi drivers');
    $mixedFound = false;
    foreach ($c5['detail']['query_groups'] as $g) {
        if ($g['driver'] === 'mixed' && $g['count'] === 2) {
            $mixedFound = true;
            break;
        }
    }
    assertTrue($mixedFound, 'shared SQL fingerprint across PDO + MySQLi reports driver=mixed');
    echo "PASS [5/10] PDO (pdo_mysql) + MySQLi mixed in same request (including driver=mixed shared group)\n";

    // 6 & 7. N+1 detection skipping /vendor/ + Eager optimized + Compare
    $vendorDir = $tmpDir . '/vendor/dbwrap';
    @mkdir($vendorDir, 0777, true);
    file_put_contents($vendorDir . '/Wrapper.php', <<<'PHP'
<?php
namespace Vendor\DbWrap;
class Wrapper {
    public function __construct(private \mysqli $db) {}
    public function findComment(int $postId): array {
        $stmt = $this->db->prepare("SELECT id, body FROM comments WHERE post_id = ?");
        $stmt->execute([$postId]);
        $rows = $stmt->get_result()->fetch_all(MYSQLI_ASSOC);
        $stmt->close();
        return $rows;
    }
    public function findCommentsIn(array $ids): array {
        $ph = implode(',', array_fill(0, count($ids), '?'));
        $res = $this->db->execute_query("SELECT id, body FROM comments WHERE post_id IN ({$ph})", $ids);
        $rows = $res->fetch_all(MYSQLI_ASSOC);
        $res->free();
        return $rows;
    }
}
PHP);

    $c6 = $runScenario('n_plus_one', "require " . var_export($vendorDir . '/Wrapper.php', true) . ";\n" . <<<'PHP'
function loadPostsN1(mysqli $db): int {
    $wrap = new \Vendor\DbWrap\Wrapper($db);
    $posts = $db->query("SELECT id FROM posts ORDER BY id")->fetch_all(MYSQLI_ASSOC);
    $cnt = 0;
    foreach ($posts as $p) {
        $cnt += count($wrap->findComment((int)$p['id']));
    }
    return $cnt;
}
$db = $connectMysqli();
$total = loadPostsN1($db);
$db->close();
echo json_encode(['total' => $total]);
PHP);

    $c7 = $runScenario('n_plus_one_fixed', "require " . var_export($vendorDir . '/Wrapper.php', true) . ";\n" . <<<'PHP'
function loadPostsEager(mysqli $db): int {
    $wrap = new \Vendor\DbWrap\Wrapper($db);
    $posts = $db->query("SELECT id FROM posts ORDER BY id")->fetch_all(MYSQLI_ASSOC);
    $ids = array_map(fn($p) => (int)$p['id'], $posts);
    return count($wrap->findCommentsIn($ids));
}
$db = $connectMysqli();
$total = loadPostsEager($db);
$db->close();
echo json_encode(['total' => $total]);
PHP);

    assertEq($c6['detail']['analysis']['n_plus_one_groups'], 1, 'MySQLi N+1 detected');
    $n1Group = null;
    foreach ($c6['detail']['query_groups'] as $g) {
        if (!empty($g['is_n_plus_one'])) {
            $n1Group = $g;
            break;
        }
    }
    assertTrue($n1Group !== null, 'N+1 group found in query_groups');
    assertEq($n1Group['driver'], 'mysqli', 'N+1 group driver=mysqli');
    assertEq($n1Group['origin_func'], 'loadPostsN1', 'N+1 origin skips /vendor/');
    assertTrue(!str_contains($n1Group['origin_file'], '/vendor/'), 'origin_file not in /vendor/');
    assertEq($c7['detail']['analysis']['n_plus_one_groups'], 0, 'Eager query has 0 N+1');

    $cmp = httpGetJson("{$baseUrl}/api/compare?base={$c6['id']}&target={$c7['id']}");
    assertEq($cmp['counts']['fixed_n_plus_one'], 1, 'Compare fixed_n_plus_one=1');
    assertEq($cmp['deltas']['total_queries'], -4, 'Compare delta_total_queries=-4');
    $fixedRow = null;
    foreach ($cmp['queries'] as $qr) {
        if (!empty($qr['n_plus_one_fixed'])) {
            $fixedRow = $qr;
            break;
        }
    }
    assertTrue($fixedRow !== null && $fixedRow['driver'] === 'mysqli', 'Compare fixed N+1 row driver=mysqli');
    echo "PASS [6/10] N+1 detection skipping /vendor/ + Compare N+1 -> Eager (fixed_n_plus_one=1, driver=mysqli)\n";

    // 8. Deep mode + memory_enabled=1 + Fiber interleaved MySQLi queries (including error handler during execute_query)
    $c8 = $runScenario('deep_mem_fiber', <<<'PHP'
function fiberQuery(mysqli $db): void {
    $db->execute_query("SELECT id FROM users WHERE id = ?", [1])->free();
    Fiber::suspend();
    $db->execute_query("SELECT id FROM users WHERE id = ?", [2])->free();
}
$db = $connectMysqli();
$other = $connectMysqli();
$f = new Fiber('fiberQuery');
$f->start($db);
$GLOBALS['pad'] = str_repeat('X', 262144);
$db->query("SELECT id FROM posts WHERE id = 1")->free();
$f->resume();

// Error handler suspending Fiber during execute_query must NOT suppress queries on other Fibers/handlers
mysqli_report(MYSQLI_REPORT_ERROR);
set_error_handler(function () use ($other): bool {
    Fiber::suspend();
    $other->query("SELECT 23 AS in_handler")->free();
    return true;
});
$f2 = new Fiber(function () use ($db): void {
    $db->execute_query("SELECT * FROM missing_in_fiber_eq");
});
$f2->start();
if ($f2->isSuspended()) {
    $other->query("SELECT 42 AS in_main_while_eq")->free();
    $f2->resume();
}
restore_error_handler();
$other->close();
$db->close();
echo json_encode(['ok' => true]);
PHP, 'deep', 1, 8192);

    assertEq($c8['detail']['analysis']['has_memory'], true, 'deep_mem_fiber has_memory=true');
    assertEq($c8['detail']['analysis']['balanced'], true, 'deep_mem_fiber balanced=true');
    assertTrue($c8['detail']['analysis']['fiber_switches'] >= 4, 'deep_mem_fiber recorded fiber switches');
    assertEq(count($c8['detail']['queries']), 6, 'deep_mem_fiber recorded all 6 MySQLi queries including error handler + Fiber');
    echo "PASS [7/10] Deep mode + memory_enabled=1 + Fiber interleaved MySQLi queries (incl. execute_query error handler)\n";

    // 9. Event buffer truncation with MySQLi queries
    $c9 = $runScenario('truncated_events', <<<'PHP'
function step(mysqli $db, int $id): void {
    $db->execute_query("SELECT name FROM users WHERE id = ?", [$id])->free();
}
$db = $connectMysqli();
step($db, 1);
step($db, 2);
step($db, 3);
$db->close();
echo json_encode(['ok' => true]);
PHP, 'always_on', 1, 4);

    assertEq($c9['detail']['analysis']['incomplete'], true, 'truncated trace marked incomplete');
    assertEq($c9['detail']['analysis']['has_memory'], true, 'truncated trace preserves span memory');
    assertEq($c9['detail']['analysis']['has_total_net_memory'], false, 'truncated trace omits total net memory');
    assertEq(count($c9['detail']['queries']), 3, 'all 3 MySQLi queries preserved despite event buffer truncation');
    echo "PASS [8/10] Event buffer truncation with memory_enabled=1 + MySQLi queries\n";

    // 10. Chrome Trace parity (daemon API vs CLI inspector-dump) + CLI --queries & --compare
    $chromeDaemon = httpGetJson("{$baseUrl}/api/traces/{$c1['id']}/chrome-trace");
    $chromeCliPath = $tmpDir . '/chrome_cli.json';
    $cliOut = [];
    exec(
        sprintf(
            '%s %s --queries --chrome-trace %s --compare %s 2>&1',
            escapeshellarg($cliBin),
            escapeshellarg($c6['file']),
            escapeshellarg($chromeCliPath),
            escapeshellarg($c7['file'])
        ),
        $cliOut,
        $cliRc
    );
    assertEq($cliRc, 0, 'CLI inspector-dump exit code 0');
    $cliTxt = implode("\n", $cliOut);
    assertTrue(str_contains($cliTxt, 'mysqli'), 'CLI output includes mysqli driver');
    assertTrue(str_contains($cliTxt, '[N+1 FIXED]'), 'CLI compare detects N+1 FIXED');

    // Also verify c1 chrome-trace via CLI & daemon both carry driver=mysqli and exact ops.
    $chromeC1CliPath = $tmpDir . '/chrome_c1_cli.json';
    exec(
        sprintf('%s %s --chrome-trace %s 2>&1', escapeshellarg($cliBin), escapeshellarg($c1['file']), escapeshellarg($chromeC1CliPath)),
        $cliOut2,
        $cliRc2
    );
    assertEq($cliRc2, 0, 'CLI chrome-trace c1 rc=0');
    $chromeCli = json_decode((string)file_get_contents($chromeC1CliPath), true);
    $extractSql = fn(array $ct): array => array_values(array_map(
        fn($e) => ['driver' => $e['args']['driver'] ?? null, 'op' => $e['args']['op'] ?? null, 'sql' => $e['args']['sql'] ?? null],
        array_filter($ct['traceEvents'] ?? [], fn($e) => ($e['cat'] ?? '') === 'sql')
    ));
    assertEq($extractSql($chromeDaemon), $extractSql($chromeCli), 'Daemon vs CLI Chrome Trace SQL parity');
    assertEq($extractSql($chromeDaemon)[2]['driver'], 'mysqli', 'Chrome Trace driver=mysqli');
    assertEq($extractSql($chromeDaemon)[2]['op'], 'execute_query', 'Chrome Trace op=execute_query');
    echo "PASS [9/10] CLI --queries, --compare, and Daemon vs CLI Chrome Trace parity\n";

    echo "PASS [10/10] All CK17 real-MariaDB MySQLi instrumentation assertions verified!\n";
} finally {
    try {
        if ($admin instanceof mysqli) {
            if ($createdDb) {
                mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
                $admin->query("DROP DATABASE `{$dbName}`");
            }
            $admin->close();
        }
    } finally {
        stopProc($daemonProc, $daemonPipes);
        stopProc($dbProc, $dbPipes);
        rmTree($tmpDir);
    }
}
