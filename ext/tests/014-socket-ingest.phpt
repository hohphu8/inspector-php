--TEST--
inspector streams traces over Unix domain socket into inspectord SQLite storage
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$daemon = realpath(__DIR__ . '/../../build/daemon/inspectord');
if (!$daemon || !is_executable($daemon)) {
    die('skip inspectord binary not built');
}
if (!function_exists('proc_open')) {
    die('skip proc_open unavailable');
}
?>
--FILE--
<?php
$daemonBin = realpath(__DIR__ . '/../../build/daemon/inspectord');
$extPath = realpath(__DIR__ . '/../modules/inspector.so');

$base = sys_get_temp_dir() . '/inspector_phpt_sock_' . getmypid();
$sock = $base . '.sock';
$db = $base . '.db';
$script = $base . '.php';

@unlink($sock);
@unlink($sock . '.lock');
@unlink($db);
@unlink($db . '-wal');
@unlink($db . '-shm');

file_put_contents($script, <<<'PHP'
<?php
function computeTotal(array $items): int { return array_sum($items); }
function checkout(): int { return computeTotal([10, 20, 30]); }
echo checkout();
PHP
);

$descriptors = [
    0 => ['pipe', 'r'],
    1 => ['pipe', 'w'],
    2 => ['pipe', 'w'],
];
$proc = proc_open(
    [$daemonBin, '--socket', $sock, '--db', $db, '--no-http', '--quiet'],
    $descriptors,
    $pipes
);
if (!is_resource($proc)) {
    die("failed to start inspectord\n");
}

// Wait until inspectord is actively accepting connections (up to 3 seconds).
$ready = false;
for ($i = 0; $i < 150; $i++) {
    if (file_exists($sock)) {
        $probe = @stream_socket_client('unix://' . $sock, $errno, $errstr, 0.1);
        if (is_resource($probe)) {
            fclose($probe);
            $ready = true;
            break;
        }
    }
    usleep(20000);
}
var_dump($ready);

$phpCmd = sprintf(
    '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.mode=always_on -d inspector.socket=%s -d inspector.socket_timeout_ms=200 %s',
    escapeshellarg(PHP_BINARY),
    escapeshellarg($extPath),
    escapeshellarg($sock),
    escapeshellarg($script)
);
$out = shell_exec($phpCmd);
var_dump($out);

// Poll SQLite until the ingested trace is committed (bounded 3s timeout, no fixed sleep).
$ingested = false;
for ($i = 0; $i < 150; $i++) {
    $cnt = trim((string) shell_exec(sprintf(
        'sqlite3 %s "SELECT COUNT(*) FROM traces;" 2>/dev/null',
        escapeshellarg($db)
    )));
    if ($cnt !== '' && (int) $cnt >= 1) {
        $ingested = true;
        break;
    }
    usleep(20000);
}
var_dump($ingested);

proc_terminate($proc, 15);
fclose($pipes[0]);
fclose($pipes[1]);
fclose($pipes[2]);
proc_close($proc);

$listOut = shell_exec(sprintf(
    '%s --db %s --list 5',
    escapeshellarg($daemonBin),
    escapeshellarg($db)
));
var_dump(str_contains($listOut, 'CLI'));
var_dump(str_contains($listOut, $script));
var_dump(str_contains($listOut, 'ok'));

// Also verify stored function rows via sqlite3 CLI if available.
$fnNames = trim((string) shell_exec(sprintf(
    'sqlite3 %s "SELECT name FROM trace_functions ORDER BY name;"',
    escapeshellarg($db)
)));
echo $fnNames . "\n";

@unlink($sock);
@unlink($sock . '.lock');
@unlink($db);
@unlink($db . '-wal');
@unlink($db . '-shm');
@unlink($script);
?>
--EXPECT--
bool(true)
string(2) "60"
bool(true)
bool(true)
bool(true)
bool(true)
checkout
computeTotal
