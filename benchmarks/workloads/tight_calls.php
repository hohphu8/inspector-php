<?php

// Stress test: 200,000 tiny userland calls + 100,000 internal strlen calls (worst-case per-call overhead).

function tinyAdd(int $a, int $b): int {
    return $a + $b;
}

function step(int $i): int {
    $v = tinyAdd($i, 1);
    return $v + strlen((string) $v);
}

$t0 = hrtime(true);
$acc = 0;
for ($i = 0; $i < 100000; $i++) {
    $acc += step($i);
}
$t1 = hrtime(true);

if ($acc <= 0) {
    exit(1);
}
printf("EXEC_MS=%.3f\n", ($t1 - $t0) / 1_000_000.0);
if (function_exists('inspector_status')) {
    $st = inspector_status();
    printf("INSP_EVENTS=%d INSP_DROPPED=%d INSP_SYMS=%d\n",
        $st['event_count'],
        $st['dropped_count'],
        $st['symbol_count']);
}
