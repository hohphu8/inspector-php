<?php

// Single-request PHP-FPM endpoint simulating a realistic framework + app request.

require_once __DIR__ . '/vendor/framework/Kernel.php';

use VendorFramework\Container;
use VendorFramework\Kernel;
use VendorFramework\MiddlewarePipeline;
use VendorFramework\QueryBuilder;

if (!class_exists('FpmPracticeService', false)) {
    class FpmPracticeService {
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

    class FpmPracticeController {
        public function __construct(private FpmPracticeService $service) {}

        public function show(array $request, array $rows): array {
            $eligible = $this->service->filterEligible($rows);
            $summary = $this->service->summarize($eligible);
            return [
                'status' => 'OK',
                'uri' => $request['uri'],
                'count' => count($eligible),
                'summary' => $summary,
            ];
        }
    }
}

$container = new Container();
$container->bind('service', fn() => new FpmPracticeService());
$container->bind('controller', fn(Container $c) => new FpmPracticeController($c->make('service')));

$kernel = new Kernel($container, new QueryBuilder(), new MiddlewarePipeline());
$controller = $container->make('controller');

$uri = $_SERVER['REQUEST_URI'] ?? '/fpm';
$json = $kernel->handle(
    ['uri' => $uri, 'trace' => []],
    fn(array $req, array $rows) => $controller->show($req, $rows)
);

header('Content-Type: application/json');
echo $json;
