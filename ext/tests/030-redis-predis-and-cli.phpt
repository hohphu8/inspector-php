--TEST--
Inspector CK21: Redis (Predis under /vendor/) capture in always_on & deep, key normalization, AUTH redaction, pipelines, and CLI --redis
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$cli = realpath(__DIR__ . '/../../build/cli/inspector-dump');
if (!$cli || !is_executable($cli)) {
    die('skip inspector-dump binary not built');
}
?>
--FILE--
<?php
declare(strict_types=1);

$php = PHP_BINARY;
$ext = realpath(__DIR__ . '/../modules/inspector.so');
$cli = realpath(__DIR__ . '/../../build/cli/inspector-dump');

$tmpDir = sys_get_temp_dir() . '/inspector_ck21_phpt_' . getmypid();
$vendorDir = $tmpDir . '/vendor/predis/predis/src';
@mkdir($vendorDir, 0777, true);

// Minimal Predis-compatible classes inside /vendor/predis/predis/ to verify
// zero-config Zend Observer registration BEFORE the /vendor/ filter.
file_put_contents($vendorDir . '/PredisStub.php', <<<'PHP'
<?php
namespace Predis\Command {
    class SimpleCommand {
        public function __construct(private string $id, private array $args = []) {}
        public function getId(): string { return $this->id; }
        public function getArguments(): array { return $this->args; }
    }
}
namespace Predis\Connection {
    class FakeParameters {
        public function __construct(public string $host = '127.0.0.1', public int $port = 6379, public int $database = 2) {}
    }
    class FakeConnection {
        private FakeParameters $params;
        public function __construct() { $this->params = new FakeParameters(); }
        public function getParameters(): FakeParameters { return $this->params; }
    }
}
namespace Predis\Pipeline {
    class Pipeline {
        public function __construct(private \Predis\Client $client) {}
        protected function executePipeline($connection, \SplQueue $commands): array {
            $out = [];
            while (!$commands->isEmpty()) {
                $cmd = $commands->dequeue();
                // Calls executeCommand internally; inspector must suppress nested commands inside pipeline.
                $out[] = $this->client->executeCommand($cmd);
            }
            return $out;
        }
        public function runBatch(array $cmds): array {
            $q = new \SplQueue();
            foreach ($cmds as $c) {
                $q->enqueue($c);
            }
            return $this->executePipeline($this->client->getConnection(), $q);
        }
    }
}
namespace Predis {
    class Client {
        private Connection\FakeConnection $conn;
        private array $store = ['user:100:profile' => '{"ok":1}'];
        public function __construct() { $this->conn = new Connection\FakeConnection(); }
        public function getConnection(): Connection\FakeConnection { return $this->conn; }
        public function executeCommand(Command\SimpleCommand $command): mixed {
            $id = strtoupper($command->getId());
            $args = $command->getArguments();
            if ($id === 'GET') {
                return $this->store[$args[0] ?? ''] ?? null;
            }
            if ($id === 'SET') {
                if (($args[0] ?? '') === 'fail:key') {
                    throw new \RuntimeException('READONLY You cannot write against a read only replica');
                }
                $this->store[$args[0]] = $args[1] ?? '';
                return 'OK';
            }
            if ($id === 'AUTH') {
                return 'OK';
            }
            return 'OK';
        }
        public function executeRaw(array $arguments, ?bool &$error = null): mixed {
            $cmd = strtoupper((string) ($arguments[0] ?? ''));
            if ($cmd === 'HGET') {
                return 'admin';
            }
            return 'OK';
        }
    }
}
PHP
);

$appScript = $tmpDir . '/app.php';
file_put_contents($appScript, <<<'PHP'
<?php
require __DIR__ . '/vendor/predis/predis/src/PredisStub.php';

function runCacheWorkload(): array {
    $client = new \Predis\Client();
    // 1. AUTH with secret (must be redacted).
    $client->executeCommand(new \Predis\Command\SimpleCommand('AUTH', ['top-secret-redis-pw']));
    // 2. Repeated GETs (1 hit, 3 misses -> triggers N+1 + low hit rate).
    for ($i = 100; $i < 104; $i++) {
        $client->executeCommand(new \Predis\Command\SimpleCommand('GET', ["user:{$i}:profile"]));
    }
    // 3. executeRaw with UUID key.
    $client->executeRaw(['HGET', 'session:550e8400-e29b-41d4-a716-446655440000', 'role']);
    // 4. Failing SET (caught exception).
    try {
        $client->executeCommand(new \Predis\Command\SimpleCommand('SET', ['fail:key', 'val']));
    } catch (\RuntimeException $e) {
    }
    // 5. Pipeline with 3 commands (must record 1 PIPELINE span, not 3 nested GETs).
    $pipe = new \Predis\Pipeline\Pipeline($client);
    $pipe->runBatch([
        new \Predis\Command\SimpleCommand('GET', ['pipe:1']),
        new \Predis\Command\SimpleCommand('GET', ['pipe:2']),
        new \Predis\Command\SimpleCommand('SET', ['pipe:3', 'v']),
    ]);
    return [
        'status' => inspector_status(),
        'redis' => inspector_redis_commands(),
    ];
}

echo json_encode(runCacheWorkload());
PHP
);

$runMode = function (string $mode) use ($php, $ext, $cli, $tmpDir, $appScript): void {
    $traceDir = $tmpDir . '/traces_' . $mode;
    @mkdir($traceDir, 0777, true);
    $cmd = sprintf(
        '%s -n -d extension=%s -d inspector.enabled=1 -d inspector.mode=%s -d inspector.trace_dir=%s %s 2>&1',
        escapeshellarg($php),
        escapeshellarg($ext),
        escapeshellarg($mode),
        escapeshellarg($traceDir),
        escapeshellarg($appScript)
    );
    $out = [];
    exec($cmd, $out, $rc);
    $rawOut = implode("\n", $out);
    $data = json_decode($rawOut, true);
    if ($rc !== 0 || !is_array($data)) {
        echo "FAIL({$mode}): rc={$rc} out={$rawOut}\n";
        return;
    }

    $cmds = $data['redis'] ?? [];
    $status = $data['status'] ?? [];
    $countOk = (count($cmds) === 8 && ($status['redis_count'] ?? -1) === 8 && ($status['dropped_redis'] ?? -1) === 0);
    $authOk = (($cmds[0]['command'] ?? '') === 'AUTH' && ($cmds[0]['key_pattern'] ?? '') === '<redacted>');
    $hitMissOk = (
        ($cmds[1]['command'] ?? '') === 'GET' &&
        ($cmds[1]['key_pattern'] ?? '') === 'user:<id>:profile' &&
        ($cmds[1]['hit'] ?? false) === true &&
        ($cmds[2]['miss'] ?? false) === true &&
        ($cmds[3]['miss'] ?? false) === true &&
        ($cmds[4]['miss'] ?? false) === true
    );
    $uuidOk = (($cmds[5]['command'] ?? '') === 'HGET' && ($cmds[5]['key_pattern'] ?? '') === 'session:<uuid>' && ($cmds[5]['hit'] ?? false) === true);
    $errOk = (($cmds[6]['command'] ?? '') === 'SET' && ($cmds[6]['error'] ?? false) === true);
    $pipeOk = (($cmds[7]['command'] ?? '') === 'PIPELINE' && ($cmds[7]['pipeline'] ?? false) === true && ($cmds[7]['batch_size'] ?? 0) === 3);
    $originOk = true;
    foreach ($cmds as $c) {
        if (!str_ends_with((string) ($c['origin_file'] ?? ''), '/app.php') || ($c['origin_func'] ?? '') !== 'runCacheWorkload') {
            $originOk = false;
            break;
        }
    }
    $secretClean = !str_contains($rawOut, 'top-secret-redis-pw');

    $files = glob($traceDir . '/trace_*.itrace') ?: [];
    $traceBytes = !empty($files) ? (string) file_get_contents($files[0]) : '';
    $traceSecretClean = ($traceBytes !== '' && !str_contains($traceBytes, 'top-secret-redis-pw'));

    $cliOut = [];
    exec(escapeshellarg($cli) . ' ' . escapeshellarg($files[0]) . ' --summary --redis --insights 2>&1', $cliOut, $cliRc);
    $cliTxt = implode("\n", $cliOut);
    $cliOk = (
        $cliRc === 0 &&
        str_contains($cliTxt, 'Trace v8') &&
        str_contains($cliTxt, 'Redis:') &&
        str_contains($cliTxt, 'user:<id>:profile') &&
        str_contains($cliTxt, 'redis.errors') &&
        str_contains($cliTxt, 'redis.n_plus_one')
    );

    echo "{$mode}_ok=" . (
        $countOk && $authOk && $hitMissOk && $uuidOk && $errOk && $pipeOk &&
        $originOk && $secretClean && $traceSecretClean && $cliOk
        ? 'yes' : 'no'
    ) . "\n";
};

$runMode('always_on');
$runMode('deep');

// Cleanup
foreach (['traces_always_on', 'traces_deep'] as $sub) {
    foreach (glob($tmpDir . '/' . $sub . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($tmpDir . '/' . $sub);
}
@unlink($appScript);
@unlink($vendorDir . '/PredisStub.php');
@rmdir($vendorDir);
@rmdir($tmpDir . '/vendor/predis/predis');
@rmdir($tmpDir . '/vendor/predis');
@rmdir($tmpDir . '/vendor');
@rmdir($tmpDir);
?>
--EXPECT--
always_on_ok=yes
deep_ok=yes
