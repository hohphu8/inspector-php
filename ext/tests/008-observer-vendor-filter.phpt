--TEST--
observer skips vendor files in always_on mode while observing app callbacks
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=always_on
--FILE--
<?php
$tmpRoot = sys_get_temp_dir() . '/inspector_test_' . getmypid();
$vendorDir = $tmpRoot . '/vendor/acme';
@mkdir($vendorDir, 0777, true);
$vendorFile = $vendorDir . '/helper.php';
file_put_contents($vendorFile, "<?php\nfunction vendor_dispatch(callable \$cb): void { \$cb(); }\n");

require $vendorFile;

function app_handler(): void {
    $a = 1;
}

function app_entry(): void {
    vendor_dispatch('app_handler');
}

app_entry();

@unlink($vendorFile);
@rmdir($vendorDir);
@rmdir($tmpRoot . '/vendor');
@rmdir($tmpRoot);

foreach (inspector_events() as $ev) {
    echo "{$ev['type']} {$ev['name']} depth={$ev['depth']}\n";
}
?>
--EXPECT--
request_begin  depth=0
func_begin app_entry depth=0
func_begin app_handler depth=1
func_end app_handler depth=1
func_end app_entry depth=0
