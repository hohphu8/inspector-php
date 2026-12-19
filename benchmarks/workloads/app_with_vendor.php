<?php

// Simulated realistic web workload: framework/vendor layer (~90% of calls) + app service/controller + JSON/array work.

require_once __DIR__ . '/vendor/framework/Kernel.php';

use VendorFramework\Container;
use VendorFramework\Kernel;
use VendorFramework\MiddlewarePipeline;
use VendorFramework\QueryBuilder;

class PracticeService {
    public function filterEligible(array $rows): array {
        $result = [];
        foreach ($rows as $row) {
            if ($row['score'] >= 30) {
                $result[] = $row;
            }
        }
        return $result;
    }

    public function summarize(array $rows): array {
        $byTag = [];
        foreach ($rows as $row) {
            $tag = $row['tag'];
            $byTag[$tag] = ($byTag[$tag] ?? 0) + $row['score'];
        }
        ksort($byTag);
        return $byTag;
    }
}

class PracticeController {
    public function __construct(private PracticeService $service) {}

    public function show(array $request, array $rows): array {
        $eligible = $this->service->filterEligible($rows);
        $summary = $this->service->summarize($eligible);
        return [
            'uri' => $request['uri'],
            'count' => count($eligible),
            'summary' => $summary,
        ];
    }
}

$t0 = hrtime(true);

$container = new Container();
$container->bind('service', fn() => new PracticeService());
$container->bind('controller', fn(Container $c) => new PracticeController($c->make('service')));

$kernel = new Kernel($container, new QueryBuilder(), new MiddlewarePipeline());
$controller = $container->make('controller');

// Run 100 simulated requests (~120-200ms) to minimize process startup noise.
$totalLen = 0;
for ($r = 0; $r < 100; $r++) {
    $json = $kernel->handle(
        ['uri' => '/practice/' . $r, 'trace' => []],
        fn(array $req, array $rows) => $controller->show($req, $rows)
    );
    $totalLen += strlen($json);
}

$t1 = hrtime(true);

if ($totalLen <= 0) {
    exit(1);
}
printf("EXEC_MS=%.3f\n", ($t1 - $t0) / 1_000_000.0);
if (function_exists('inspector_status')) {
    $st = inspector_status();
    printf("INSP_EVENTS=%d INSP_DROPPED=%d INSP_SYMS=%d\n",
        $st['event_count'],
        $st['dropped_count'],
        $st['symbol_count']);
}
