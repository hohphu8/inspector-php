# inspectord

[![CI](https://github.com/hohphu8/inspectord/actions/workflows/ci.yml/badge.svg)](https://github.com/hohphu8/inspectord/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PHP 8.4](https://img.shields.io/badge/PHP-8.4%20NTS-777BB4.svg)](https://www.php.net/)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](CMakeLists.txt)
[![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey.svg)](docs/ck01.md)

Low-overhead, local-first PHP runtime profiler, daemon, and DevTools Web UI built in C/C++20 with Zend Observer and an epoll/SQLite collector.

Goal: keep runtime overhead low enough to stay enabled during daily local development, while still offering deep call-tree tracing, PDO/MySQLi SQL analysis, sync/async HTTP outbound waterfalls, opt-in per-span memory flame graphs, automated bottleneck diagnosis, and before/after request comparison.

## Architecture

```text
PHP CLI / PHP-FPM Worker (ext/modules/inspector.so)
  |  Zend Observer hooks (userland calls, Fibers, PDO/MySQLi, cURL sync/async)
  |  Pre-allocated 16B EventBuffer + optional int64 memory side buffer
  |  Non-blocking fail-open AF_UNIX send (or .itrace v4 file dump)
  v
inspectord (C++20 epoll collector + SQLite WAL + HTTP/SSE API)
  |  GET /api/traces, /api/traces/{id}, /api/traces/{id}/diagnosis, /api/compare, /api/events
  v
DevTools Web UI (ui/, zero dependencies) + inspector-dump CLI
```

## Key features

- **Selective `always_on` tracing**: skips internal functions and `/vendor/` files at Zend Observer registration time to keep hot-path overhead low; switch to `deep` mode for full call-stack visibility.
- **Fiber, generator, recursion, and exception aware**: tracks separate Fiber stacks, reports `wall`, `active`, `suspended`, `observed_self`, and `unobserved` time without double-counting recursion or inflating truncated frames.
- **Zero-config PDO and MySQLi SQL instrumentation**: hooks PDO (`prepare`, `query`, `exec`, `execute`) and MySQLi OOP/procedural APIs (`query`, `real_query`, `execute_query`, `prepare`, `stmt_execute`, `multi_query`), resolving application call sites skipping `/vendor/`.
- **Zero-config outbound HTTP (`curl_exec` and `curl_multi_*`) instrumentation**: captures sync and async/concurrent HTTP calls (including Guzzle `CurlMultiHandler` and Laravel `Http::pool()`), sanitized host/path (stripping credentials, query strings, and path secrets), status code, cURL errno, redirects, handle/connection reuse, upload/download bytes, `DNS / TCP / TLS / TTFB / Download` phase timings, merged HTTP wall time, and peak concurrency.
- **SQL fingerprinting and N+1 detection**: normalizes literals, comments, named params, and `IN (...)` lists to flag duplicate and N+1 query patterns.
- **Opt-in per-span memory profiling**: captures aligned `int64_t` Zend memory snapshots in `.itrace` v4 (`inspector.memory_enabled=1`), computes Fiber-aware signed net/self deltas, and renders Memory Growth and Memory Released Flame Graphs.
- **Automated bottleneck analysis and Compare Insights**: deterministic 17-rule C++ diagnosis engine covering PHP, Database, Network, Memory, and truncation (`GET /api/traces/{id}/diagnosis`, `inspector-dump --insights [--json]`, Web UI `Insights` tab, and line-shift-resilient Compare Insights in `GET /api/compare`).
- **Fail-open multi-worker PHP-FPM support**: refreshes PID across `fork()`, uses bounded non-blocking Unix domain socket writes so a dead or stalled daemon never hangs PHP workers, and batches SQLite writes inside `inspectord`.
- **Interactive DevTools Web UI**: realtime SSE request list, Perfetto-style Timeline/Flame Graph with SQL and HTTP Outbound tracks (minimap, wheel zoom, `Shift+Wheel` pan, `Shift+Drag` range measurement, Left-Heavy Aggregated Time and Memory Flame Graphs, search highlight, Perfetto JSON export), Database tab, Network Waterfall tab, Hotspots, virtualized Call Tree, Compare tab, and Insights tab with deep linking.

## Quick start

### Requirements

- Linux (x86_64 or arm64)
- PHP 8.4 NTS with development headers (`php8.4-cli`, `php8.4-dev`, `php8.4-fpm`, `php8.4-sqlite3`, `php8.4-opcache`)
- C++20 compiler (`g++` >= 11 or `clang++` >= 14)
- `cmake`, `ninja-build`, `make`, `autoconf`, `libsqlite3-dev`

### 1. Build and test

```bash
make all
make test
```

### 2. Start `inspectord`

```bash
./build/daemon/inspectord \
  --socket /tmp/php-inspector.sock \
  --db /tmp/inspector.db \
  --http 127.0.0.1:9090 \
  --ui-dir ./ui
```

### 3. Run a traced PHP script and open the UI

```bash
php8.4 -d extension=ext/modules/inspector.so \
  -d inspector.enabled=1 \
  -d inspector.mode=always_on \
  -r '
function loadOrders() {
    $pdo = new PDO("sqlite::memory:");
    $pdo->exec("CREATE TABLE comments (id INT, post_id INT)");
    $pdo->exec("INSERT INTO comments VALUES (1,1),(2,2),(3,3),(4,4)");
    $s = $pdo->prepare("SELECT * FROM comments WHERE post_id = ?");
    for ($i = 1; $i <= 4; $i++) { $s->execute([$i]); usleep(1000); }
}
loadOrders();
'
```

Open `http://127.0.0.1:9090` to inspect the Timeline, SQL track, Database N+1 alerts, Hotspots, Call Tree, and Compare view.

For offline `.itrace` inspection or CLI comparison:

```bash
./build/cli/inspector-dump request.itrace --summary --queries --insights
./build/cli/inspector-dump request.itrace --insights --json
./build/cli/inspector-dump before.itrace --compare after.itrace
```

## Layout

- `core/`: C++20 runtime, analyzer, SQL/HTTP analyzers, diagnosis engine, diff engine, binary `.itrace` v4 codec (v1-v4 compatible), and Unix socket transport (no Zend dependency).
- `ext/`: Thin C Zend extension (`inspector.so`) and `noexcept` `extern "C"` bridge (`ext/inspector_bridge.cpp`), plus PHPT tests.
- `daemon/`: C++20 `inspectord` epoll collector, SQLite WAL storage with versioned migrations, and embedded HTTP/SSE server.
- `cli/`: C++20 `inspector-dump` tool for `.itrace` summaries, call trees, hotspots, queries, Chrome Trace export, and diffing.
- `ui/`: Zero-dependency HTML/CSS/JS DevTools frontend.
- `benchmarks/`: C++ core microbenchmarks, PHP overhead suite, and multi-worker PHP-FPM + OPcache harness.
- `docs/`: Checkpoint design notes and benchmark logs.

## Makefile targets

```bash
make all             # Build core, CLI, daemon, benchmarks, and inspector.so
make core            # Build CMake targets (RelWithDebInfo)
make test            # Run test-core, test-core-asan, and test-ext
make test-core       # Run C++ unit tests (RelWithDebInfo)
make test-core-asan  # Run C++ unit tests with ASan, UBSan, and LSan
make test-ext        # Run PHPT extension test suite
make test-fpm        # Run multi-worker PHP-FPM integrity and backpressure tests
make test-laravel      # Verify inspector on a real Laravel app with PHP-FPM + OPcache
make test-laravel-http # Verify outbound curl_exec and curl_multi HTTP tracing on Laravel with PHP-FPM + OPcache
make bench             # Run C++ microbenchmarks and PHP overhead suite
make bench-fpm       # Run PHP-FPM + OPcache multi-worker verification and benchmarks
make bench-laravel   # Run multi-round Laravel + PHP-FPM + OPcache overhead benchmarks
make clean           # Remove build artifacts
```

## INI directives

| Directive | Default | Scope | Description |
|---|---|---|---|
| `inspector.enabled` | `0` | `SYSTEM` | Enable event recording and Zend Observer registration |
| `inspector.memory_enabled` | `0` | `SYSTEM` | Opt-in per-span Zend memory snapshot capture (int64 side buffer) |
| `inspector.mode` | `always_on` | `SYSTEM` | `always_on`, `deep`, or `observer_only` |
| `inspector.socket` | `/tmp/php-inspector.sock` | `SYSTEM \| PERDIR` | Daemon Unix socket path (empty disables socket send) |
| `inspector.socket_timeout_ms` | `10` | `SYSTEM \| PERDIR` | Bounded non-blocking send timeout in ms (`1..5000`) |
| `inspector.trace_dir` | `""` | `SYSTEM \| PERDIR` | Output directory for `.itrace` files (empty disables file dump) |
| `inspector.buffer_capacity` | `65536` | `SYSTEM` | Pre-allocated event slots per worker (16 bytes each) |

## Checkpoints

- [CK01](docs/ck01.md): C++20 core library and PHP 8.4 NTS extension skeleton
- [CK02](docs/ck02.md): Zend Observer fcall hooks, selective filtering, and per-request SymbolTable
- [CK03](docs/ck03.md): Binary trace format (.itrace), request metadata, and inspector-dump CLI
- [CK04](docs/ck04.md): Fork PID fix, closure/generator/fiber correctness, call tree analyzer, and CLI views
- [CK05](docs/ck05.md): Overhead benchmarks across 6 configurations and hot-path bridge optimization
- [CK06](docs/ck06.md): Non-blocking Unix domain socket transport, epoll `inspectord`, and SQLite storage
- [CK07](docs/ck07.md): Multi-worker PHP-FPM + OPcache integrity, backpressure, batched SQLite ingest, and 1/4/8/16 worker benchmarks
- [CK08-CK09](docs/ck08.md): Embedded HTTP/SSE API and DevTools Web UI (realtime list, Canvas timeline/flame graph, hotspots, call tree)
- [CK10-CK11](docs/ck10.md): PDO SQL instrumentation, `/vendor/` origin resolution, `.itrace` v2, SQL fingerprinting, N+1 detection, and Database UI tab
- [CK12](docs/ck12.md): Request comparison engine, `GET /api/compare`, `inspector-dump --compare`, and Web UI Compare tab
- [CK13](docs/ck13.md): Real-world Laravel 13 + PHP-FPM + OPcache integration, edge-case hardening, and multi-round overhead benchmarks
- [CK14](docs/ck14.md): Synchronous outbound HTTP instrumentation (`curl_exec`), `.itrace` v3, Network Waterfall tab, Timeline HTTP track, and Compare HTTP diff
- [CK15](docs/ck15.md): Async outbound HTTP instrumentation (`curl_multi_*`, Guzzle `CurlMultiHandler`, Laravel `Http::pool()`), HTTP wall-time/concurrency analysis, and parallel Timeline swimlanes
- [CK16](docs/ck16.md): Opt-in per-span memory profiling, `.itrace` v4 side buffer, Fiber-aware memory analyzer, and Memory Flame Graph
- [CK17](docs/ck17.md): MySQLi OOP and procedural SQL instrumentation, driver attribution, and real MariaDB verification
- [CK18](docs/ck18.md): Automated bottleneck analysis (17 rules), `GET /api/traces/{id}/diagnosis`, CLI `--insights`, Web UI Insights tab, and Compare Insights

## Contributing and security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, architecture guidelines, and test requirements.
- See [SECURITY.md](SECURITY.md) for local-development security scope and vulnerability reporting.
- See [CHANGELOG.md](CHANGELOG.md) for release notes and checkpoint history.
- Licensed under the [MIT License](LICENSE).
