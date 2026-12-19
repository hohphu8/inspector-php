--TEST--
observer distinguishes closures across address reuse and deduplicates loop closures
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=always_on
--FILE--
<?php
// Allocate and free closures from two distinct declarations to encourage
// zend_closure memory reuse within the same request.
for ($i = 0; $i < 20; $i++) {
    $a = function (int $x): int {
        return $x + 1;
    };
    $a($i);
    unset($a);

    $b = function (int $x): int {
        return $x * 2;
    };
    $b($i);
    unset($b);
}

$status = inspector_status();
$events = inspector_events();

// Exactly 2 distinct closure symbols, not 1 (collision) and not 40 (duplicate per instance).
var_dump($status['incomplete']);
var_dump($status['symbol_count']);

$idsByLine = [];
foreach ($events as $ev) {
    if ($ev['type'] === 'func_begin') {
        $idsByLine[$ev['line']] = $ev['symbol_id'];
    }
}
var_dump(count($idsByLine));
$ids = array_values($idsByLine);
var_dump($ids[0] !== $ids[1]);
?>
--EXPECT--
bool(false)
int(2)
int(2)
bool(true)
