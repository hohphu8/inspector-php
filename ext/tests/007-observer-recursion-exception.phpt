--TEST--
observer handles recursion, void calls, and caught exception unwinding accurately
--EXTENSIONS--
inspector
--INI--
inspector.enabled=1
inspector.mode=always_on
--FILE--
<?php
function noopVoid(): void {
    $x = 1 + 1;
}

function fact(int $n): int {
    if ($n <= 1) {
        return 1;
    }
    return $n * fact($n - 1);
}

function failInner(): void {
    throw new RuntimeException('boom');
}

function failOuter(): void {
    failInner();
}

noopVoid();
$res = fact(3);
try {
    failOuter();
} catch (RuntimeException $e) {
    // caught
}

var_dump($res);
foreach (inspector_events() as $ev) {
    echo "{$ev['type']} {$ev['name']} depth={$ev['depth']} flags={$ev['flags']}\n";
}
?>
--EXPECT--
int(6)
request_begin  depth=0 flags=0
func_begin noopVoid depth=0 flags=0
func_end noopVoid depth=0 flags=0
func_begin fact depth=0 flags=0
func_begin fact depth=1 flags=0
func_begin fact depth=2 flags=0
func_end fact depth=2 flags=0
func_end fact depth=1 flags=0
func_end fact depth=0 flags=0
func_begin failOuter depth=0 flags=0
func_begin failInner depth=1 flags=0
func_end failInner depth=1 flags=2
func_end failOuter depth=0 flags=2
