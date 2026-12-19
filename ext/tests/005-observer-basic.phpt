--TEST--
observer records userland call hierarchy and skips internal functions in always_on mode
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=always_on
--FILE--
<?php
class Cart {
    public function calculateTotal(array $items): int {
        return array_sum($items);
    }
}

function checkout(): int {
    $cart = new Cart();
    return $cart->calculateTotal([100, 200, 300]);
}

$total = checkout();
var_dump($total);

$events = inspector_events();
$prevTs = 0;
foreach ($events as $ev) {
    if ($ev['timestamp_ns'] < $prevTs) {
        echo "NON_MONOTONIC\n";
    }
    $prevTs = $ev['timestamp_ns'];
    echo "{$ev['type']} {$ev['name']} depth={$ev['depth']} flags={$ev['flags']}\n";
}
?>
--EXPECT--
int(600)
request_begin  depth=0 flags=0
func_begin checkout depth=0 flags=0
func_begin Cart::calculateTotal depth=1 flags=0
func_end Cart::calculateTotal depth=1 flags=0
func_end checkout depth=0 flags=0
