--TEST--
inspector marks trace truncated cleanly when event buffer capacity is exceeded
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=always_on
inspector.buffer_capacity=6
--FILE--
<?php
function ping(int $n): int {
    return $n + 1;
}

for ($i = 0; $i < 10; $i++) {
    ping($i);
}

$status = inspector_status();
var_dump($status['buffer_capacity']);
var_dump($status['event_count']);
var_dump($status['dropped_count'] > 0);
var_dump($status['incomplete']);
?>
--EXPECT--
int(6)
int(6)
bool(true)
bool(false)
