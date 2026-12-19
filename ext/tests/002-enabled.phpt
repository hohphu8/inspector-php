--TEST--
inspector records request lifecycle when enabled
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=deep
inspector.buffer_capacity=1024
inspector.socket=/tmp/test-inspector.sock
--FILE--
<?php
$status = inspector_status();
var_dump($status['enabled']);
var_dump($status['active']);
var_dump($status['mode']);
var_dump($status['socket']);
var_dump($status['buffer_capacity']);
var_dump($status['event_size']);
var_dump($status['request_count']);
var_dump($status['event_count']);
var_dump($status['dropped_count']);
?>
--EXPECT--
bool(true)
bool(true)
string(4) "deep"
string(24) "/tmp/test-inspector.sock"
int(1024)
int(16)
int(1)
int(1)
int(0)
