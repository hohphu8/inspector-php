--TEST--
observer handles generators including yield resume and early termination
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=always_on
--FILE--
<?php
function stepHelper(int $v): int {
    return $v * 10;
}

function makeNumbers(): Generator {
    yield stepHelper(1);
    yield stepHelper(2);
    yield stepHelper(3);
}

$out = [];
foreach (makeNumbers() as $n) {
    $out[] = $n;
    if ($n === 20) {
        break; // early termination before generator finishes naturally
    }
}

$status = inspector_status();
$events = inspector_events();

var_dump($out);
var_dump($status['incomplete']);

$begins = 0;
$ends = 0;
foreach ($events as $ev) {
    if ($ev['type'] === 'func_begin') {
        $begins++;
    } elseif ($ev['type'] === 'func_end') {
        $ends++;
    }
}
var_dump($begins === $ends);
var_dump($begins >= 4);
?>
--EXPECT--
array(2) {
  [0]=>
  int(10)
  [1]=>
  int(20)
}
bool(false)
bool(true)
bool(true)
