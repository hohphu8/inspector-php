--TEST--
inspector extension loads with default INI values
--EXTENSIONS--
inspector
--FILE--
<?php
var_dump(extension_loaded('inspector'));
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
bool(false)
bool(false)
string(9) "always_on"
string(23) "/tmp/php-inspector.sock"
int(65536)
int(16)
int(0)
int(0)
int(0)
