--TEST--
Inspector CK24: W3C traceparent parsing, inheritance, outbound cURL propagation with header preservation, host allowlist, trigger_on_traceparent, and v8 CLI
--EXTENSIONS--
inspector
--SKIPIF--
<?php
$extDir = PHP_EXTENSION_DIR;
if (!file_exists($extDir . '/curl.so')) {
    echo 'skip curl extension not available in ' . $extDir;
}
?>
--FILE--
<?php
$tmpDir = sys_get_temp_dir() . '/inspector_ck24_phpt_' . getmypid();
@mkdir($tmpDir, 0755, true);
$extPath = realpath(__DIR__ . '/../modules/inspector.so');
$dumpBin = realpath(__DIR__ . '/../../build/cli/inspector-dump');
$extDir = PHP_EXTENSION_DIR;

function runCli(string $extPath, string $extDir, string $traceDir, array $ini, array $env, string $code): array {
    foreach (glob($traceDir . '/*.itrace') ?: [] as $f) {
        @unlink($f);
    }
    $args = [
        PHP_BINARY,
        '-n',
        '-d', 'extension=' . $extDir . '/curl.so',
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

// Start a local echo server to inspect outbound headers on real HTTP calls.
$srv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$name = stream_socket_get_name($srv, false);
[, $port] = explode(':', $name);
fclose($srv);

$router = $tmpDir . '/echo.php';
file_put_contents($router, <<<'PHP'
<?php
header('Content-Type: application/json');
echo json_encode([
    'tp' => $_SERVER['HTTP_TRACEPARENT'] ?? null,
    'auth' => $_SERVER['HTTP_AUTHORIZATION'] ?? null,
    'x_custom' => $_SERVER['HTTP_X_CUSTOM'] ?? null,
]);
PHP
);

$srvProc = proc_open(
    [PHP_BINARY, '-n', '-S', '127.0.0.1:' . $port, $router],
    [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
    $srvPipes
);
$ready = false;
for ($i = 0; $i < 50; $i++) {
    $fp = @fsockopen('127.0.0.1', (int)$port, $e1, $e2, 0.1);
    if ($fp) {
        fclose($fp);
        $ready = true;
        break;
    }
    usleep(30000);
}

try {
    echo "server_ready=" . ($ready ? "yes" : "no") . "\n";

    // 1. Root trace generates valid 55-char W3C traceparent and exposes service_name
    $r1 = runCli($extPath, $extDir, $tmpDir,
        ['inspector.service_name' => 'gateway-svc'],
        [],
        '$tc = inspector_trace_context(); $tp = inspector_traceparent(); echo json_encode([preg_match("/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/", $tp) === 1, $tc["parent_span_id"] === "", $tc["service_name"] === "gateway-svc", $tp === $tc["traceparent"]]);'
    );
    echo "1_root=" . $r1['out'] . "\n";

    // 2. Inbound W3C traceparent inheritance + fresh span_id
    $inTp = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01';
    $r2 = runCli($extPath, $extDir, $tmpDir,
        ['inspector.service_name' => 'billing-svc'],
        ['HTTP_TRACEPARENT' => $inTp],
        '$tc = inspector_trace_context(); echo json_encode([$tc["trace_id"] === "4bf92f3577b34da6a3ce929d0e0e4736", $tc["parent_span_id"] === "00f067aa0ba902b7", $tc["span_id"] !== "00f067aa0ba902b7", strlen($tc["span_id"]) === 16]);'
    );
    echo "2_inherit=" . $r2['out'] . "\n";

    // 3. Invalid traceparent ignored cleanly (generates new root)
    $r3 = runCli($extPath, $extDir, $tmpDir,
        [],
        ['HTTP_TRACEPARENT' => '00-00000000000000000000000000000000-00f067aa0ba902b7-01'],
        '$tc = inspector_trace_context(); echo json_encode([strlen($tc["trace_id"]) === 32, $tc["trace_id"] !== "00000000000000000000000000000000", $tc["parent_span_id"] === ""]);'
    );
    echo "3_invalid=" . $r3['out'] . "\n";

    // 4. Opt-in trigger_on_traceparent: off respects on_demand; on triggers on sampled=01 only
    $r4Off = runCli($extPath, $extDir, $tmpDir,
        ['inspector.trigger_mode' => 'on_demand', 'inspector.trigger_on_traceparent' => '0'],
        ['HTTP_TRACEPARENT' => $inTp],
        'echo inspector_status()["recording"] ? "rec" : "skip";'
    );
    $r4On1 = runCli($extPath, $extDir, $tmpDir,
        ['inspector.trigger_mode' => 'on_demand', 'inspector.trigger_on_traceparent' => '1'],
        ['HTTP_TRACEPARENT' => $inTp],
        '$st = inspector_status(); echo ($st["recording"] ? "rec" : "skip") . ":" . implode(",", $st["trigger_reasons"]);'
    );
    $r4On0 = runCli($extPath, $extDir, $tmpDir,
        ['inspector.trigger_mode' => 'on_demand', 'inspector.trigger_on_traceparent' => '1'],
        ['HTTP_TRACEPARENT' => '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00'],
        'echo inspector_status()["recording"] ? "rec" : "skip";'
    );
    echo "4_trig=" . $r4Off['out'] . "/" . count($r4Off['files']) . " " . $r4On1['out'] . "/" . count($r4On1['files']) . " " . $r4On0['out'] . "/" . count($r4On0['files']) . "\n";

    // 5. Outbound cURL propagation preserves user headers, links child_span_id, respects propagate_hosts & user traceparent
    $code5 = <<<PHP
\$tc = inspector_trace_context();
\$ch = curl_init("http://127.0.0.1:{$port}/a");
curl_setopt(\$ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt(\$ch, CURLOPT_HTTPHEADER, ['Authorization: Bearer keep-me', 'X-Custom: abc']);
\$b1 = json_decode((string)curl_exec(\$ch), true);

// Second call on SAME reused handle to localhost (NOT in propagate_hosts=127.0.0.1):
// injected traceparent MUST be restored/removed while Authorization & X-Custom remain!
curl_setopt(\$ch, CURLOPT_URL, "http://localhost:{$port}/b");
\$b2 = json_decode((string)curl_exec(\$ch), true);

// Third call where app explicitly sets traceparent: Inspector MUST NOT overwrite it!
\$manualTp = '00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01';
curl_setopt(\$ch, CURLOPT_URL, "http://127.0.0.1:{$port}/c");
curl_setopt(\$ch, CURLOPT_HTTPHEADER, ['Authorization: Bearer keep-me', 'Traceparent: ' . \$manualTp]);
\$b3 = json_decode((string)curl_exec(\$ch), true);

\$reqs = inspector_http_requests();
\$c1 = \$reqs[0]['child_span_id'] ?? '';
\$c2 = \$reqs[1]['child_span_id'] ?? '';
\$c3 = \$reqs[2]['child_span_id'] ?? '';
echo json_encode([
    'b1_auth' => \$b1['auth'] === 'Bearer keep-me' && \$b1['x_custom'] === 'abc',
    'b1_tp_linked' => \$b1['tp'] === ('00-' . \$tc['trace_id'] . '-' . \$c1 . '-01') && strlen(\$c1) === 16,
    'b2_restored' => \$b2['auth'] === 'Bearer keep-me' && \$b2['x_custom'] === 'abc' && \$b2['tp'] === null && \$c2 === '',
    'b3_user_tp' => \$b3['auth'] === 'Bearer keep-me' && \$b3['tp'] === \$manualTp && \$c3 === '',
]);
PHP;
    $r5 = runCli($extPath, $extDir, $tmpDir,
        [
            'inspector.service_name' => 'api-gw',
            'inspector.propagate_traceparent' => '1',
            'inspector.propagate_hosts' => '127.0.0.1',
        ],
        ['HTTP_TRACEPARENT' => $inTp],
        $code5
    );
    echo "5_prop=" . $r5['out'] . "\n";

    // 6. CLI inspector-dump --summary --http prints v8 Trace ID and HTTP child span
    $dump = ($dumpBin && count($r5['files']) === 1)
        ? (string)shell_exec(escapeshellarg($dumpBin) . ' ' . escapeshellarg($r5['files'][0]) . ' --summary --http')
        : '';
    echo "6_cli=" . (
        str_contains($dump, 'Trace v8') &&
        str_contains($dump, 'Trace ID: 4bf92f3577b34da6a3ce929d0e0e4736') &&
        str_contains($dump, 'service=api-gw') &&
        str_contains($dump, 'span=')
        ? 'yes' : 'no'
    ) . "\n";

    // 7. Regressions A, B, C, E, F:
    //    A) curl_errno()/curl_error() preserved on connection error (sync & multi)
    //    B) Stringable __toString() called 1x, reference mutation ignored, partial setopt_array preserved
    //    C) curl_multi late URL & HTTPHEADER set after add_handle before exec still propagates
    //    E) UTF-8 service_name "dịch-vụ" preserved intact
    //    F) head_triggered=true on propagated trigger
    $deadSock = stream_socket_server('tcp://127.0.0.1:0', $de, $ds, STREAM_SERVER_BIND);
    $deadName = stream_socket_get_name($deadSock, false);
    [, $deadPort] = explode(':', $deadName);
    fclose($deadSock);

    $code7 = <<<PHP
// A1: sync connection refused keeps curl_errno=7 and non-empty curl_error
\$chErr = curl_init("http://127.0.0.1:{$deadPort}/fail");
curl_setopt(\$chErr, CURLOPT_RETURNTRANSFER, true);
\$okErr = curl_exec(\$chErr);
\$syncErrno = curl_errno(\$chErr);
\$syncError = curl_error(\$chErr);
// Reuse same handle to working URL after error -> succeeds with fresh traceparent
curl_setopt(\$chErr, CURLOPT_URL, "http://127.0.0.1:{$port}/after-err");
\$afterErr = json_decode((string)curl_exec(\$chErr), true);

// A2 + C: multi error preserves errno=7; multi late URL + header gets traceparent
\$mh = curl_multi_init();
\$mErr = curl_init("http://127.0.0.1:{$deadPort}/mfail");
curl_setopt(\$mErr, CURLOPT_RETURNTRANSFER, true);
curl_multi_add_handle(\$mh, \$mErr);

\$mLate = curl_init();
curl_setopt(\$mLate, CURLOPT_RETURNTRANSFER, true);
curl_multi_add_handle(\$mh, \$mLate);
curl_setopt(\$mLate, CURLOPT_URL, "http://127.0.0.1:{$port}/late");
curl_setopt(\$mLate, CURLOPT_HTTPHEADER, ['X-Custom: late-hdr']);

do {
    \$st = curl_multi_exec(\$mh, \$active);
    if (\$active) curl_multi_select(\$mh, 0.1);
} while (\$active && \$st === CURLM_OK);
while (\$info = curl_multi_info_read(\$mh)) {}
\$multiErrno = curl_errno(\$mErr);
\$multiError = curl_error(\$mErr);
\$lateBody = json_decode((string)curl_multi_getcontent(\$mLate), true);
curl_multi_remove_handle(\$mh, \$mErr);
curl_multi_remove_handle(\$mh, \$mLate);
curl_multi_close(\$mh);

// B1: Stringable header calls __toString() exactly once across 2 execs and does not leak lifetime
class HdrObj {
    public int \$n = 0;
    public function __toString(): string { return 'X-Custom: obj-' . (++\$this->n); }
}
\$obj = new HdrObj();
\$weak = WeakReference::create(\$obj);
\$chObj = curl_init("http://127.0.0.1:{$port}/obj");
curl_setopt(\$chObj, CURLOPT_RETURNTRANSFER, true);
curl_setopt(\$chObj, CURLOPT_HTTPHEADER, [\$obj]);
\$o1 = json_decode((string)curl_exec(\$chObj), true);
\$o2 = json_decode((string)curl_exec(\$chObj), true);
\$objCalls = \$obj->n;
unset(\$obj);
\$weakAlive = (\$weak->get() !== null);

// B2: Referenced header value snapshot at setopt time
\$refVal = 'X-Custom: original';
\$chRef = curl_init("http://127.0.0.1:{$port}/ref");
curl_setopt(\$chRef, CURLOPT_RETURNTRANSFER, true);
curl_setopt(\$chRef, CURLOPT_HTTPHEADER, [&\$refVal]);
\$refVal = 'X-Custom: modified';
\$refBody = json_decode((string)curl_exec(\$chRef), true);

// B3: Partial curl_setopt_array failure preserves applied X-Custom header
\$chPart = curl_init("http://127.0.0.1:{$port}/part");
curl_setopt(\$chPart, CURLOPT_RETURNTRANSFER, true);
try {
    curl_setopt_array(\$chPart, [CURLOPT_HTTPHEADER => ['X-Custom: partial-ok'], 9999999 => 'bad']);
} catch (\\Throwable \$e) {
}
\$partBody = json_decode((string)curl_exec(\$chPart), true);

// R1: Failed curl_setopt_array (bad-then-header & bad-header) after injected transfer never reuses stale traceparent
\$chReuse = curl_init("http://127.0.0.1:{$port}/reuse1");
curl_setopt(\$chReuse, CURLOPT_RETURNTRANSFER, true);
curl_setopt(\$chReuse, CURLOPT_HTTPHEADER, ['X-Custom: orig']);
\$rFirst = json_decode((string)curl_exec(\$chReuse), true);
try { curl_setopt_array(\$chReuse, [9999999 => true, CURLOPT_HTTPHEADER => ['X-Custom: nope']]); } catch (\\Throwable \$e) {}
\$rAfterBad = json_decode((string)curl_exec(\$chReuse), true);
\$recs1 = inspector_http_requests();
\$cidAfterBad = \$recs1[array_key_last(\$recs1)]['child_span_id'] ?? '';
try { curl_setopt_array(\$chReuse, [CURLOPT_HTTPHEADER => 42]); } catch (\\Throwable \$e) {}
\$rAfterType = json_decode((string)curl_exec(\$chReuse), true);
\$recs2 = inspector_http_requests();
\$cidAfterType = \$recs2[array_key_last(\$recs2)]['child_span_id'] ?? '';
\$tid = inspector_trace_context()['trace_id'];
\$r1Ok = (\$rAfterBad['x_custom'] ?? '') === 'orig' &&
        (\$rAfterBad['tp'] ?? '') === "00-{\$tid}-{\$cidAfterBad}-01" &&
        (\$rAfterBad['tp'] ?? '') !== (\$rFirst['tp'] ?? '') &&
        (\$rAfterType['x_custom'] ?? '') === 'orig' &&
        (\$rAfterType['tp'] ?? '') === "00-{\$tid}-{\$cidAfterType}-01" &&
        (\$rAfterType['tp'] ?? '') !== (\$rAfterBad['tp'] ?? '');

// R4: Failed transfer leaves lazy headers pending. A failed option before a
// non-final HTTPHEADER must not cause the previous ID to be sent on retries.
\$retry = curl_init("http://127.0.0.1:{$deadPort}/retry");
curl_setopt(\$retry, CURLOPT_RETURNTRANSFER, true);
curl_setopt(\$retry, CURLOPT_HTTPHEADER, ['X-Custom: old']);
\$r4Ok = curl_exec(\$retry) === false && curl_errno(\$retry) === 7;
\$seen = inspector_http_requests();
\$firstId = \$seen[array_key_last(\$seen)]['child_span_id'] ?? '';
\$r4Ok = \$r4Ok && \$firstId !== '';
try {
    curl_setopt_array(\$retry, [
        9999999 => true,
        CURLOPT_HTTPHEADER => ['X-Custom: unprocessed'],
        CURLOPT_TIMEOUT => 2,
    ]);
} catch (\\Throwable \$e) {}
\$ids = [\$firstId];
foreach ([\$retry, curl_copy_handle(\$retry)] as \$next) {
    curl_setopt(\$next, CURLOPT_URL, "http://127.0.0.1:{$port}/retry");
    \$body = json_decode((string)curl_exec(\$next), true);
    \$recs = inspector_http_requests();
    \$id = \$recs[array_key_last(\$recs)]['child_span_id'] ?? '';
    \$r4Ok = \$r4Ok && (\$body['x_custom'] ?? '') === 'old' &&
        ((\$id === '' && (\$body['tp'] ?? null) === null) ||
         (\$id !== '' && !in_array(\$id, \$ids, true) &&
          (\$body['tp'] ?? '') === "00-{\$tid}-{\$id}-01"));
    \$ids[] = \$id;
}

// R2: Reference in CURLOPT_HTTPHEADER mutated by subsequent/preceding Stringable option in curl_setopt_array
\$mVal1 = 'X-Custom: orig1';
class MutAgent {
    public function __construct(private string &\$ref, private string \$next) {}
    public function __toString(): string { \$this->ref = \$this->next; return 'MutAgent'; }
}
\$chMut1 = curl_init("http://127.0.0.1:{$port}/mut1");
curl_setopt(\$chMut1, CURLOPT_RETURNTRANSFER, true);
curl_setopt_array(\$chMut1, [CURLOPT_HTTPHEADER => [&\$mVal1], CURLOPT_USERAGENT => new MutAgent(\$mVal1, 'X-Custom: new1')]);
\$mut1Body = json_decode((string)curl_exec(\$chMut1), true);
\$mVal2 = 'X-Custom: orig2';
\$chMut2 = curl_init("http://127.0.0.1:{$port}/mut2");
curl_setopt(\$chMut2, CURLOPT_RETURNTRANSFER, true);
curl_setopt_array(\$chMut2, [CURLOPT_USERAGENT => new MutAgent(\$mVal2, 'X-Custom: new2'), CURLOPT_HTTPHEADER => [&\$mVal2]]);
\$mut2Body = json_decode((string)curl_exec(\$chMut2), true);
\$r2Ok = (\$mut1Body['x_custom'] ?? '') === 'orig1' && (\$mut1Body['tp'] ?? null) === null &&
        (\$mut2Body['x_custom'] ?? '') === 'new2' && (\$mut2Body['tp'] ?? null) === null;

// R3: CURLOPT_WRITEFUNCTION updating headers for next transfer preserves child_span_id on both transfers
\$chCb = curl_init("http://127.0.0.1:{$port}/cb1");
\$cbBuf = '';
curl_setopt(\$chCb, CURLOPT_WRITEFUNCTION, function (\$ch, \$data) use (&\$cbBuf) {
    \$cbBuf .= \$data;
    curl_setopt(\$ch, CURLOPT_HTTPHEADER, ['X-Custom: cb-next']);
    return strlen(\$data);
});
curl_exec(\$chCb);
\$cb1 = json_decode(\$cbBuf, true);
\$recsCb1 = inspector_http_requests();
\$cidCb1 = \$recsCb1[array_key_last(\$recsCb1)]['child_span_id'] ?? '';
\$cbBuf = '';
curl_exec(\$chCb);
\$cb2 = json_decode(\$cbBuf, true);
\$recsCb2 = inspector_http_requests();
\$cidCb2 = \$recsCb2[array_key_last(\$recsCb2)]['child_span_id'] ?? '';
\$r3Ok = \$cidCb1 !== '' && (\$cb1['tp'] ?? '') === "00-{\$tid}-{\$cidCb1}-01" &&
        \$cidCb2 !== '' && (\$cb2['tp'] ?? '') === "00-{\$tid}-{\$cidCb2}-01" &&
        (\$cb2['x_custom'] ?? '') === 'cb-next' && \$cidCb1 !== \$cidCb2;

\$st = inspector_status();
echo json_encode([
    'a_sync' => \$okErr === false && \$syncErrno === 7 && \$syncError !== '' && is_string(\$afterErr['tp'] ?? null),
    'a_multi' => \$multiErrno === 7 && \$multiError !== '',
    'c_late' => (\$lateBody['x_custom'] ?? '') === 'late-hdr' && is_string(\$lateBody['tp'] ?? null),
    'b_str' => \$objCalls === 1 && (\$o1['x_custom'] ?? '') === 'obj-1' && (\$o2['x_custom'] ?? '') === 'obj-1' && !\$weakAlive,
    'b_ref' => (\$refBody['x_custom'] ?? '') === 'original' && is_string(\$refBody['tp'] ?? null),
    'b_part' => (\$partBody['x_custom'] ?? '') === 'partial-ok',
    'e_utf8' => \$st['service_name'] === "d\\u{1ECB}ch-v\\u{1EE5}",
    'f_head' => \$st['head_triggered'] === true,
    'r1_reuse' => \$r1Ok,
    'r2_mut' => \$r2Ok,
    'r3_cb' => \$r3Ok,
    'r4_retry' => \$r4Ok,
]);
PHP;
    $r7 = runCli($extPath, $extDir, $tmpDir,
        [
            'inspector.service_name' => "d\u{1ECB}ch-v\u{1EE5}",
            'inspector.trigger_mode' => 'on_demand',
            'inspector.trigger_on_traceparent' => '1',
            'inspector.propagate_traceparent' => '1',
            'inspector.propagate_hosts' => '127.0.0.1',
        ],
        ['HTTP_TRACEPARENT' => $inTp],
        $code7
    );
    echo "7_reg=" . $r7['out'] . "\n";
} finally {
    if (is_resource($srvProc)) {
        proc_terminate($srvProc);
        foreach ($srvPipes as $p) {
            if (is_resource($p)) fclose($p);
        }
        proc_close($srvProc);
    }
    foreach (glob($tmpDir . '/*') ?: [] as $f) {
        @unlink($f);
    }
    @rmdir($tmpDir);
}
?>
--EXPECT--
server_ready=yes
1_root=[true,true,true,true]
2_inherit=[true,true,true,true]
3_invalid=[true,true,true]
4_trig=skip/0 rec:propagated/1 skip/0
5_prop={"b1_auth":true,"b1_tp_linked":true,"b2_restored":true,"b3_user_tp":true}
6_cli=yes
7_reg={"a_sync":true,"a_multi":true,"c_late":true,"b_str":true,"b_ref":true,"b_part":true,"e_utf8":true,"f_head":true,"r1_reuse":true,"r2_mut":true,"r3_cb":true,"r4_retry":true}
