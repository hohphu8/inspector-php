--TEST--
observer records internal functions with internal flag in deep mode
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=deep
--FILE--
<?php
function calculateTotal(array $items): int {
    return array_sum($items);
}

function checkout(): int {
    return calculateTotal([10, 20, 30]);
}

$sum = checkout();
$events = inspector_events();
var_dump($sum);

foreach ($events as $ev) {
    echo "{$ev['type']} {$ev['name']} depth={$ev['depth']} flags={$ev['flags']}\n";
}
?>
--EXPECT--
int(60)
request_begin  depth=0 flags=0
func_begin checkout depth=0 flags=0
func_begin calculateTotal depth=1 flags=0
func_begin array_sum depth=2 flags=1
func_end array_sum depth=2 flags=1
func_end calculateTotal depth=1 flags=0
func_end checkout depth=0 flags=0
