--TEST--
observer tracks interleaved Fiber suspend and resume with separate call stacks
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=always_on
--FILE--
<?php
function mainHelper(): int {
    return 99;
}

function fiberStep(string $tag): string {
    return $tag;
}

function runFiber(): string {
    $a = fiberStep('before');
    $resumed = Fiber::suspend($a);
    $b = fiberStep('after');
    return $a . ':' . $resumed . ':' . $b;
}

function entry(): string {
    $fiber = new Fiber('runFiber');
    $first = $fiber->start();
    mainHelper();
    $fiber->resume('mid');
    return $first . '|' . $fiber->getReturn();
}

$result = entry();
$status = inspector_status();
$events = inspector_events();

var_dump($result);
var_dump($status['incomplete']);

$switches = 0;
foreach ($events as $ev) {
    if ($ev['type'] === 'fiber_switch') {
        $switches++;
        echo "fiber_switch fiber={$ev['symbol_id']} depth={$ev['depth']}\n";
    } elseif ($ev['type'] === 'func_begin' || $ev['type'] === 'func_end') {
        echo "{$ev['type']} {$ev['name']} depth={$ev['depth']}\n";
    }
}
var_dump($switches >= 4);
?>
--EXPECT--
string(23) "before|before:mid:after"
bool(false)
func_begin entry depth=0
fiber_switch fiber=1 depth=0
func_begin runFiber depth=0
func_begin fiberStep depth=1
func_end fiberStep depth=1
fiber_switch fiber=0 depth=1
func_begin mainHelper depth=1
func_end mainHelper depth=1
fiber_switch fiber=1 depth=1
func_begin fiberStep depth=1
func_end fiberStep depth=1
func_end runFiber depth=0
fiber_switch fiber=0 depth=1
func_end entry depth=0
bool(true)
