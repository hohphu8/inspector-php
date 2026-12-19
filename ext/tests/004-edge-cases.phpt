--TEST--
inspector handles zero buffer capacity and unknown mode safely
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=unknown_mode
inspector.buffer_capacity=0
--FILE--
<?php
$status = inspector_status();
var_dump($status['enabled']);
var_dump($status['active']);
var_dump($status['mode']);
var_dump($status['buffer_capacity']);
var_dump($status['request_count']);
var_dump($status['event_count']);
var_dump($status['dropped_count']);
?>
--EXPECT--
bool(true)
bool(true)
string(9) "always_on"
int(0)
int(1)
int(0)
int(1)
