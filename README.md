# inspectord

[![Release](https://img.shields.io/github/v/release/hohphu8/inspectord)](https://github.com/hohphu8/inspectord/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/hohphu8/inspectord/ci.yml?branch=main&label=CI)](https://github.com/hohphu8/inspectord/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PHP 8.2-8.5](https://img.shields.io/badge/PHP-8.2%20%7C%208.3%20%7C%208.4%20%7C%208.5%20NTS-777BB4.svg)](https://www.php.net/)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](CMakeLists.txt)
[![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey.svg)](#requirements)

Low-overhead, local-first PHP 8.2-8.5 runtime profiler, C++20 epoll/SQLite daemon, CLI analyzer, and zero-dependency DevTools Web UI.

Built to stay enabled during daily local development without stalling PHP workers, while giving end-to-end visibility into PHP execution, PDO/MySQLi SQL queries, Redis (`phpredis` + `Predis`), sync/async outbound HTTP calls, opt-in per-span memory deltas, exceptions/PHP errors, automated bottleneck diagnosis, before/after request diffs, performance trends, and W3C `traceparent` distributed tracing.

## Screenshots

### Timeline & Async HTTP / SQL Tracks
![Timeline and Async HTTP Tracks](docs/assets/timeline-flame.png)

### Cross-Service W3C Distributed Waterfall (`gateway -> billing -> catalog`)
![W3C Distributed Waterfall](docs/assets/distributed-waterfall.png)

### Automated Bottleneck Diagnosis (`Insights`)
![Automated Insights Diagnosis](docs/assets/insights-diagnosis.png)

### Before/After Request Compare (`N+1 FIXED`, 19 -> 5 SQL Queries)
![Compare Diff View](docs/assets/compare-diff.png)

### Memory Flame Graph (`Memory Released`)
![Memory Released Flame Graph](docs/assets/memory-flame.png)

### Request History & Performance Trends (`p50 / p95 / p99`)
![Performance Trends Dashboard](docs/assets/trends-dashboard.png)

## 2-Minute Quick Start

### Option A: Docker Compose 3-Service Demo (Recommended)

Run `inspectord` + Redis 7 + three instrumented PHP services (`gateway -> billing -> catalog`) with one command:

```bash
git clone https://github.com/hohphu8/inspectord.git
cd inspectord
docker compose up --build
```

- Demo app: `http://127.0.0.1:8080` (includes a one-click **Run All Scenarios** button plus individual routes for Distributed Checkout, SQL N+1 before/after, Slow SQL, Memory Growth & Release, HTTP Timeout, Exceptions, and Redis)
- DevTools UI: `http://127.0.0.1:9090`
- Select another PHP version with `PHP_VERSION=8.5 docker compose up --build` (supports `8.2`, `8.3`, `8.4`, `8.5`).

### Option B: Zero-Docker Local Demo (Linux)

```bash
make demo
```

Builds everything, pre-seeds the demo SQLite databases, starts `inspectord` plus `gateway`, `billing`, and `catalog`, seeds initial traffic, and prints the live URLs (`http://127.0.0.1:8080` and `http://127.0.0.1:9090`).

### Option C: Install Release Binaries (Linux `x86_64`, glibc >= 2.35)

Prebuilt Linux `x86_64` binaries (`inspectord`, `inspector-dump`, and PHP `8.2`-`8.5` NTS `inspector.so`) are built against a glibc `2.35` baseline (compatible with Ubuntu 22.04+, Debian 12 bookworm+, official `php:8.x-*-bookworm` Docker images, and Ubuntu 24.04+). On Alpine/musl, `arm64`, or older glibc systems, use `--from-source` below.

```bash
curl -fsSL https://raw.githubusercontent.com/hohphu8/inspectord/main/scripts/install.sh | sudo bash
```

Or build and install from a local checkout:

```bash
./scripts/install.sh --from-source --prefix /usr/local
```

After installing `inspector.so`, enable it in your PHP INI (for example `/etc/php/8.4/cli/conf.d/99-inspector.ini` or your PHP-FPM `php.ini`):

```ini
extension=inspector.so
inspector.enabled=1
inspector.mode=always_on
inspector.socket=/tmp/php-inspector.sock
```

Start the installed daemon (automatically discovers `PREFIX/share/inspectord/ui`):

```bash
inspectord --socket /tmp/php-inspector.sock --db /tmp/inspector.db --http 127.0.0.1:9090
```

Verify your PHP ABI, extension loading, INI settings, daemon socket, and HTTP API anytime with:

```bash
# When installed on PATH:
inspector-doctor
# Or directly from a source checkout:
./bin/inspector-doctor --php php8.4
# Machine-readable JSON output:
./bin/inspector-doctor --json
```

## Architecture

```text
PHP CLI / PHP-FPM Worker (ext/modules/inspector.so, PHP 8.2-8.5 NTS)
  |  Zend Observer hooks (userland calls, Fibers, PDO, MySQLi, Redis, cURL, Errors)
  |  Pre-allocated 16B EventBuffer + optional int64 memory side buffer
  |  W3C traceparent + head/tail triggers + non-blocking fail-open AF_UNIX send (.itrace v8)
  v
inspectord (C++20 epoll collector + SQLite WAL v10 + HTTP/SSE API)
  |  /api/traces, /api/distributed/{trace_id}, /api/traces/{id}/diagnosis, /api/compare, /api/trends
  v
DevTools Web UI (ui/, zero dependencies) + inspector-dump CLI + inspector-doctor
```

## Features

- **Low-overhead selective tracing**: `always_on` skips internal functions and `/vendor/` files at Zend Observer registration time; switch to `deep` for full call-stack visibility. Fiber, generator, recursion, and exception-unwind aware.
- **Zero-config SQL profiling (PDO + MySQLi)**: hooks PDO and MySQLi OOP/procedural APIs, resolves application call sites skipping `/vendor/`, fingerprints SQL, and flags duplicate, slow, failing, and N+1 queries.
- **Zero-config Redis profiling (`phpredis` + `Predis`)**: hooks `Redis`/`RedisCluster` and `Predis\Client`/`Pipeline` (even under `/vendor/`) with privacy-safe key pattern normalization, `AUTH`/`ACL`/`HELLO` redaction, cache hit/miss rate, pipeline batching, and repeated/blocking command detection.
- **Sync and async outbound HTTP (`curl_exec`, `curl_multi_*`)**: traces Guzzle `CurlHandler` / `CurlMultiHandler` and Laravel `Http::pool()` with privacy-first URL sanitization, `DNS / TCP / TLS / TTFB / Download` phase timings, merged union wall time, and peak concurrency.
- **W3C `traceparent` Distributed Tracing**: parses/inherits incoming `traceparent`, exposes `inspector_traceparent()` and `inspector_trace_context()`, supports opt-in automatic cURL header propagation (`inspector.propagate_traceparent=1` with host allowlist and zero app error/header interference), and renders cross-service Gantt waterfalls (`G`).
- **Opt-in memory delta profiling**: enable `inspector.memory_enabled=1` to record aligned `int64_t` Zend memory snapshots for Fiber-aware net/self memory hotspots and Memory Growth / Memory Released Flame Graphs.
- **Automated bottleneck analysis and Compare Insights**: deterministic 24-rule C++20 diagnosis engine across PHP, Database, Network, Redis, Memory, Errors, and truncation, plus line-shift-resilient before/after request comparison (`fixed`, `new`, `regressed`, `improved`, `incomplete`).
- **Request History & Performance Trends**: SQLite endpoint normalization and aggregated `p50`/`p95`/`p99` latency, error rate, chronological regression trend, time-series chart, and top SQL/HTTP/Redis offenders across `15m` to `All` windows with zero PHP overhead.
- **Trigger-based Profiling**: head-based on-demand triggers (HTTP header, query param, cookie with constant-time `trigger_token`), URI glob `include_uris`/`exclude_uris`, fork-safe probabilistic `sample_rate`, programmatic `inspector_trigger()`, propagated `traceparent` sampling, and tail-based `trigger_slow_ms` / `trigger_memory_mb` / `trigger_on_error` / `trigger_on_n_plus_one` capture.
- **Fail-open multi-worker PHP-FPM support**: fork-safe PID tracking, bounded non-blocking Unix domain socket writes so a stopped or stalled daemon never hangs PHP workers, and decoupled batched SQLite ingest with automatic retention cleanup.

## Building from Source

### Requirements

- Linux (`x86_64` or `arm64`)
- PHP 8.2, 8.3, 8.4, or 8.5 NTS with development headers (`phpX.Y-cli`, `phpX.Y-dev`, `phpX.Y-fpm`, `phpX.Y-sqlite3`, `phpX.Y-curl`, plus `phpX.Y-opcache` on 8.2-8.4; optional `phpX.Y-mysql` / `phpX.Y-redis`)
- C++20 compiler (`g++` >= 11 or `clang++` >= 14)
- `cmake`, `ninja-build`, `make`, `autoconf`, `libsqlite3-dev` (plus `sqlite3` CLI for `make test-fpm`)

### 1. Build and test

```bash
make all
make test
make doctor
```

Target a specific PHP version by overriding `PHP`, `PHPIZE`, and `PHP_CONFIG`:

```bash
PHP=php8.5 PHPIZE=phpize8.5 PHP_CONFIG=php-config8.5 make ext-configure all test-ext test-fpm
```

### 2. Start `inspectord`

```bash
./build/daemon/inspectord \
  --socket /tmp/php-inspector.sock \
  --db /tmp/inspector.db \
  --http 127.0.0.1:9090 \
  --ui-dir ./ui
```

### 3. Profile a CLI script

Use the same PHP binary that `make all` built `ext/modules/inspector.so` against (default `php8.4` when present, or whichever `PHP=` you passed to `make`):

```bash
php8.4 -d extension=ext/modules/inspector.so \
  -d inspector.enabled=1 \
  -d inspector.mode=always_on \
  -d inspector.memory_enabled=1 \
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

### 4. Profile PHP-FPM (Laravel, Symfony, WordPress)

Add to your local PHP-FPM `php.ini` (or pool config with `php_admin_value`):

```ini
extension=/path/to/inspectord/ext/modules/inspector.so
inspector.enabled=1
inspector.mode=always_on
inspector.socket=/tmp/php-inspector.sock
; Optional: per-span Zend memory deltas for Memory Flame Graph
inspector.memory_enabled=1
; Optional: service name & outbound cURL traceparent propagation
inspector.service_name=api
inspector.propagate_traceparent=1
inspector.propagate_hosts=127.0.0.1,localhost,*.internal
```

Open `http://127.0.0.1:9090` to explore Performance Trends (`T`), Distributed Waterfall (`G`), and all 9 DevTools tabs (`1`-`9`, `?` for shortcuts):

1. `Timeline / Flame Graph` (`1`): chronological Timeline, Left-Heavy Time / Memory Growth / Memory Released Flame Graphs, SQL, HTTP, Redis, and Error tracks, Perfetto JSON export.
2. `Database` (`2`): PDO/MySQLi query timeline, N+1 and error alerts, SQL copy.
3. `Hotspots` (`3`): sortable time and memory breakdown per function.
4. `Call Tree` (`4`): virtualized expandable call hierarchy.
5. `Compare` (`5`): pin a baseline to diff duration, memory, SQL, HTTP, Redis, errors, functions, and Insights.
6. `Network` (`6`): outbound HTTP waterfall, phase breakdown, host/endpoint groups, peak concurrency.
7. `Insights` (`7`): ranked bottleneck diagnostics (24 rules), wall-clock breakdown, and one-click deep links into other tabs.
8. `Errors` (`8`): caught/uncaught exceptions, PHP warnings/deprecations, `@`-suppressed visibility, stack traces, and Timeline jump.
9. `Redis` (`9`): `phpredis` and `Predis` command timeline, normalized key groups, cache hit/miss rate, pipeline batches, and repeated/blocking alerts.
10. `Distributed` (`G`): cross-service W3C `traceparent` Gantt waterfall with span linkage and one-click trace switching.

## CLI (`inspector-dump` & `inspector-doctor`)

Inspect offline `.itrace` files (v1-v8 compatible) or verify your environment:

```bash
# Check PHP ABI, extension load, INI settings, socket, and daemon health
./bin/inspector-doctor

# Summary, hotspots, SQL queries, HTTP calls, Redis commands, errors, and insights
./build/cli/inspector-dump request.itrace --summary --hotspots --queries --http --redis --errors --insights

# Machine-readable diagnosis JSON (matches GET /api/traces/{id}/diagnosis)
./build/cli/inspector-dump request.itrace --insights --json

# Memory-sorted hotspots and call tree
./build/cli/inspector-dump request.itrace --hotspots --sort-mem --tree

# Before/after request diff (functions, SQL, HTTP, Redis, errors, and Compare Insights)
./build/cli/inspector-dump before.itrace --compare after.itrace

# Export Chrome Trace / Perfetto JSON (PHP + SQL + HTTP + Redis + Errors tracks)
./build/cli/inspector-dump request.itrace --chrome-trace trace.json
```

## HTTP API (`inspectord`)

| Endpoint | Description |
|---|---|
| `GET /api/health` | Daemon health check and stored trace count |
| `GET /api/storage` | Storage usage, retention policy, and auto-cleanup stats |
| `POST /api/storage/cleanup` | Run retention cleanup, incremental vacuum, and WAL checkpoint |
| `GET /api/traces?limit=50&uri=...&pinned=1&triggered=1&errors=1&redis=1&trace_id=...` | List recent trace summaries (optional URI, pinned, triggered, error, Redis, and W3C trace ID filters) |
| `GET /api/distributed/{trace_id}` | Cross-service W3C distributed trace waterfall and span linkage |
| `GET /api/traces/{id}` | Full trace detail (symbols, nodes, hotspots, SQL, HTTP, Redis, errors) |
| `POST /api/traces/{id}/pin` | Pin a trace so auto-cleanup and default Clear preserve it |
| `DELETE /api/traces/{id}/pin` | Unpin a trace |
| `GET /api/traces/{id}/diagnosis` | On-demand 24-rule bottleneck diagnosis JSON |
| `GET /api/traces/{id}/chrome-trace` | Perfetto / Chrome Trace JSON export |
| `GET /api/compare?base=A&target=B` | Structured diff of functions, SQL, HTTP, Redis, errors, and Insights |
| `GET /api/trends?window=1h&endpoint=...&sort=p95` | Aggregated `p50`/`p95`/`p99` latency, time-series buckets, endpoint rollups, and top SQL/HTTP/Redis offenders |
| `GET /api/events` | Server-Sent Events stream for live trace and storage updates |
| `DELETE /api/traces[?include_pinned=1]` | Clear unpinned traces by default (pass `?include_pinned=1` to delete pinned traces too) |

### Storage retention defaults

Starting with CK19, `inspectord` automatically cleans up unpinned traces using `--max-traces 10000`, `--max-db-size 1G`, `--retention 24h`, and `--cleanup-interval 30s`. Pass `0` for any limit you want to disable (for example, `--max-traces 0 --max-db-size 0 --retention 0`) or pin important traces. See [docs/ck19.md](docs/ck19.md) for details.

## INI directives

| Directive | Default | Scope | Description |
|---|---|---|---|
| `inspector.enabled` | `0` | `SYSTEM` | Enable event recording and Zend Observer registration |
| `inspector.mode` | `always_on` | `SYSTEM` | `always_on`, `deep`, or `observer_only` |
| `inspector.memory_enabled` | `0` | `SYSTEM` | Opt-in per-span Zend memory snapshot capture (`int64_t` side buffer) |
| `inspector.socket` | `/tmp/php-inspector.sock` | `SYSTEM \| PERDIR` | Daemon Unix socket path (empty disables socket send) |
| `inspector.socket_timeout_ms` | `10` | `SYSTEM \| PERDIR` | Bounded non-blocking send timeout in ms (`1..5000`) |
| `inspector.trace_dir` | `""` | `SYSTEM \| PERDIR` | Output directory for `.itrace` files (empty disables file dump) |
| `inspector.buffer_capacity` | `65536` | `SYSTEM` | Pre-allocated event slots per worker (16 bytes each) |
| `inspector.trigger_mode` | `auto` | `SYSTEM \| PERDIR` | `auto`, `always`, `conditional`, or `on_demand` |
| `inspector.trigger_header` | `X-Inspector-Profile` | `SYSTEM \| PERDIR` | HTTP header name for on-demand trigger (preferred when using `trigger_token`) |
| `inspector.trigger_query` | `""` | `SYSTEM \| PERDIR` | Optional query parameter for on-demand trigger (stripped from stored trace URIs) |
| `inspector.trigger_cookie` | `""` | `SYSTEM \| PERDIR` | Optional cookie name for on-demand trigger |
| `inspector.trigger_token` | `""` | `SYSTEM \| PERDIR` | Shared secret validated in constant time for on-demand triggers |
| `inspector.trigger_slow_ms` | `0` | `SYSTEM \| PERDIR` | Tail-based slow request threshold in ms (`0` disables) |
| `inspector.trigger_memory_mb` | `0` | `SYSTEM \| PERDIR` | Tail-based peak memory threshold in MiB (`0` disables) |
| `inspector.trigger_on_error` | `0` | `SYSTEM \| PERDIR` | Tail-based trigger on active PHP/SQL/HTTP/Redis errors |
| `inspector.trigger_on_n_plus_one` | `0` | `SYSTEM \| PERDIR` | Tail-based trigger on detected SQL N+1 queries |
| `inspector.trigger_on_traceparent` | `0` | `SYSTEM \| PERDIR` | Opt-in head trigger when incoming W3C `traceparent` has `sampled=1` |
| `inspector.sample_rate` | `""` | `SYSTEM \| PERDIR` | Head sampling probability `0.0..1.0` (empty = auto) |
| `inspector.include_uris` | `""` | `SYSTEM \| PERDIR` | Comma-separated URI path globs to include |
| `inspector.exclude_uris` | `""` | `SYSTEM \| PERDIR` | Comma-separated URI path globs to skip |
| `inspector.distributed_tracing` | `1` | `SYSTEM \| PERDIR` | Enable W3C `traceparent` parsing, ID generation, and `inspector_traceparent()` |
| `inspector.service_name` | `""` | `SYSTEM \| PERDIR` | Logical service name attached to traces for distributed waterfall views |
| `inspector.propagate_traceparent` | `0` | `SYSTEM \| PERDIR` | Opt-in automatic `traceparent` header injection on outbound cURL HTTP calls |
| `inspector.propagate_hosts` | `""` | `SYSTEM \| PERDIR` | Comma-separated hostname globs allowed for automatic `traceparent` propagation |

## Makefile targets

```bash
make all               # Build core, CLI, daemon, benchmarks, and inspector.so
make core              # Build CMake targets (RelWithDebInfo)
make test              # Run test-core, test-core-asan, and test-ext
make test-core         # Run C++ unit tests (RelWithDebInfo)
make test-core-asan    # Run C++ unit tests with ASan, UBSan, and LSan
make test-ext          # Run PHPT extension test suite
make test-fpm          # Run multi-worker PHP-FPM integrity and backpressure tests
make test-mysqli       # Run real MariaDB/MySQL MySQLi verification harness
make test-laravel      # Verify on a Laravel app with PHP-FPM + OPcache
make test-laravel-http # Verify sync/async HTTP tracing on Laravel with PHP-FPM + OPcache
make doctor            # Run inspector-doctor environment diagnostics
make demo              # Launch local 3-service demo (gateway -> billing -> catalog)
make bench             # Run C++ microbenchmarks and PHP overhead suite
make bench-fpm         # Run PHP-FPM + OPcache multi-worker benchmarks
make bench-laravel     # Run multi-round Laravel + PHP-FPM + OPcache benchmarks
make bench-memory      # Run Laravel memory capture overhead benchmarks
make clean             # Remove build artifacts
```

## Layout

- `core/`: Standalone C++20 runtime, W3C trace context & trigger engine, call-tree/memory/SQL/HTTP/Redis/error analyzers, 24-rule diagnosis engine, diff engine, `.itrace` v8 codec (v1-v8 compatible), and Unix socket transport (no Zend dependency).
- `ext/`: Thin C Zend extension (`inspector.so`, PHP 8.2-8.5 NTS), `noexcept` `extern "C"` bridge (`ext/inspector_bridge.cpp`), and PHPT tests.
- `daemon/`: C++20 `inspectord` epoll collector, decoupled SQLite WAL ingest worker, and embedded HTTP/SSE server.
- `cli/`: C++20 `inspector-dump` CLI tool.
- `bin/`: Standalone `inspector-doctor` diagnostic CLI.
- `scripts/`: ABI-verified release & source installer (`scripts/install.sh`).
- `examples/demo/`: 3-service distributed PHP showcase (`gateway -> billing -> catalog`) with local and Docker Compose runners.
- `docker/`: PHP 8.2-8.5 extension container definition (`docker/Dockerfile.php`).
- `ui/`: Zero-dependency HTML/CSS/JS DevTools frontend.
- `benchmarks/`: Core microbenchmarks, PHP/FPM overhead suites, and Laravel/MySQLi verification harnesses.
- `docs/`: Detailed design notes, screenshots (`docs/assets/`), and checkpoint logs (`docs/ck01.md` through `docs/ck25.md`).

## Documentation, contributing, and security

- Architecture notes and checkpoint logs: [docs/](docs/) and [CHANGELOG.md](CHANGELOG.md).
- Local setup, coding rules, and PR checklist: [CONTRIBUTING.md](CONTRIBUTING.md).
- Threat model and private vulnerability reporting: [SECURITY.md](SECURITY.md).
- Licensed under the [MIT License](LICENSE).
