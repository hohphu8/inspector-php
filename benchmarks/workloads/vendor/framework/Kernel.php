<?php

namespace VendorFramework;

// Simulated framework/vendor layer (~90% of function calls in typical Laravel/Symfony apps).

class Container {
    private array $bindings = [];

    public function bind(string $id, callable $factory): void {
        $this->bindings[$id] = $factory;
    }

    public function make(string $id): mixed {
        return ($this->bindings[$id])($this);
    }
}

class QueryBuilder {
    public function normalizeRow(array $row): array {
        $out = [];
        foreach ($row as $k => $v) {
            $out[strtolower((string) $k)] = is_string($v) ? trim($v) : $v;
        }
        return $out;
    }

    public function hydrate(array $rows): array {
        $hydrated = [];
        foreach ($rows as $row) {
            $hydrated[] = $this->normalizeRow($row);
        }
        return $hydrated;
    }
}

class MiddlewarePipeline {
    private array $pipes = [];

    public function through(array $pipes): self {
        $this->pipes = $pipes;
        return $this;
    }

    public function process(array $request, callable $destination): array {
        $runner = array_reduce(
            array_reverse($this->pipes),
            function (callable $next, callable $pipe): callable {
                return function (array $req) use ($pipe, $next): array {
                    return $pipe($req, $next);
                };
            },
            $destination
        );
        return $runner($request);
    }
}

class Kernel {
    public function __construct(
        private Container $container,
        private QueryBuilder $qb,
        private MiddlewarePipeline $pipeline
    ) {}

    public function handle(array $request, callable $controller): string {
        $pipes = [];
        for ($i = 0; $i < 8; $i++) {
            $pipes[] = function (array $req, callable $next) use ($i): array {
                $req['trace'][] = 'mw_' . $i;
                $res = $next($req);
                $res['headers']['X-MW-' . $i] = 'ok';
                return $res;
            };
        }

        $response = $this->pipeline->through($pipes)->process($request, function (array $req) use ($controller): array {
            $rawRows = [];
            for ($i = 0; $i < 600; $i++) {
                $rawRows[] = [
                    'ID' => $i + 1,
                    'TITLE' => '  Question #' . $i . '  ',
                    'SCORE' => ($i * 7) % 100,
                    'TAG' => '  part_' . ($i % 7) . '  ',
                ];
            }
            $rows = $this->qb->hydrate($rawRows);
            return $controller($req, $rows);
        });

        return json_encode($response, JSON_THROW_ON_ERROR);
    }
}
