--TEST--
inspector phpinfo output
--EXTENSIONS--
inspector
--FILE--
<?php
ob_start();
phpinfo(INFO_MODULES);
$info = ob_get_clean();
var_dump(str_contains($info, 'inspector support => enabled'));
var_dump(str_contains($info, 'event struct size => 16 bytes'));
var_dump(str_contains($info, 'inspector.enabled'));
var_dump(str_contains($info, 'inspector.mode'));
var_dump(str_contains($info, 'inspector.socket'));
var_dump(str_contains($info, 'inspector.buffer_capacity'));
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
