<?php

// Stress test: 5,000 sequential Fibers created, suspended, resumed, and destroyed.

function fiberJob(int $id): int {
    $v = Fiber::suspend($id + 1);
    return $v * 2;
}

$t0 = hrtime(true);
$sum = 0;
for ($i = 0; $i < 5000; $i++) {
    $f = new Fiber('fiberJob');
    $mid = $f->start($i);
    $f->resume($mid);
    $sum += $f->getReturn();
}
$t1 = hrtime(true);

if ($sum <= 0) {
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
