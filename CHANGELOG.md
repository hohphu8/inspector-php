# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - 2026-12-24

### Added

- **CK18 (Automated Bottleneck Analysis, Insights Tab, and Compare Insights)**:
  - Deterministic 17-rule C++20 diagnosis engine (`core/include/inspector/diagnosis.hpp`, `core/src/diagnosis.cpp`) covering PHP execution (blocking-I/O-adjusted self/inclusive time, recursion, excessive calls), Database (N+1, duplicates, slow queries, SQL errors with read/write and CTE/batch safety), Network (timeouts, HTTP/transport errors, repeated calls, sequential vs async union wall-clock), Memory (CK16 observer-boundary growth, hotspots, and churn with saturating `int64_t` math), and domain-scoped truncation downgrades.
  - Shared UTF-8-validating, `LC_NUMERIC`-independent JSON serializer (`core/include/inspector/json.hpp`, `diagnosis_to_json()`), on-demand `GET /api/traces/{id}/diagnosis`, and `inspector-dump <trace> --insights [--json]` with strict API/CLI parity (`028-diagnosis-api-cli-parity.phpt`).
  - Web UI `Insights` tab (shortcut `7`) with severity badge, race-safe async loading, wall-clock breakdown bars with explicit SQL/HTTP overlap callout, category/severity filters, Copy JSON, and deep links to Timeline, Database, Network, Call Tree, Hotspots, and Memory Flame Graph.
  - Compare Insights engine (`compare_diagnoses()` in `core/src/compare.cpp`) with uncapped hotspot comparison, PHP/Memory/SQL/HTTP line-shift and PHP 8.4 nested-closure resilience, domain-scoped truncation/memory/mode/`.itrace` v1-v2 comparability guards, exposed across `GET /api/compare`, `inspector-dump --compare`, Web UI `Compare` tab, and Laravel 13 SQL + HTTP verification (`docs/ck18.md`).
- **CK17 (MySQLi Instrumentation - OOP and Procedural)**:
  - `QueryFlags::DriverMySQLi` (`1 << 1`) and `QueryOp::{RealQuery, ExecuteQuery, MultiQuery}` within `.itrace` v4 (zero format bump; 16-byte `Event`, 64-byte `TraceHeader`, and 32-byte `QueryRecordHeader` unchanged), sharing SQL fingerprinting, N+1 detection, and Compare with PDO.
  - Zend Observer hooks for OOP `mysqli` / `mysqli_stmt` (`query`, `real_query`, `execute_query`, `multi_query`, `next_result`, `close`, `prepare`, `stmt::__construct`, `stmt::prepare`, `stmt::execute`, `stmt::close`) and procedural `mysqli_*` (including `mysqli_execute` alias) using Zend weakref statement & batch tracking (`g_mysqli_stmts`, `g_mysqli_multi_batches`) with zero compile/link dependency on `ext/mysqli`, zero bound-value leakage, weak-typed `Stringable` SQL resolution, late `multi_query` error propagation via `next_result()`, and full support for `MYSQLI_REPORT_OFF` / `MYSQLI_REPORT_STRICT`, re-prepare, handle reuse, Fibers, error handlers, and `memory_enabled=0/1`.
  - Exposed `"driver"` (`"pdo"` | `"mysqli"` | `"mixed"`) and new SQL ops across `inspector_queries()`, daemon `/api/traces/{id}`, `/api/traces/{id}/chrome-trace`, `/api/compare`, `inspector-dump`, and Web UI (`Database` tab, `Timeline`, Tooltip, Span Inspector, `Compare`).
  - Added `benchmarks/mysqli_run.php`, `make test-mysqli` ephemeral `/tmp` MariaDB verification harness, `026-mysqli-optional-load.phpt`, `027-pdo-driver-tag.phpt`, and `docs/ck17.md`.
- **CK16 (Opt-in Memory Delta Profiling and Memory Flame Graph)**:
  - Opt-in `inspector.memory_enabled=0` backed by a separate pre-allocated `int64_t` side buffer in `EventBuffer` (keeping 16-byte `Event` and 64-byte `TraceHeader` unchanged), dedicated memory observer hooks, FPM pool override reconciliation + `USE_ZEND_ALLOC=0` handling, and compact `zend_string`-deduplicated `inspector_events()` export.
  - `.itrace` v4 format (`TraceFlags::HasMemory = 1 << 4`, optional `event_count * 8` byte memory section after HTTP, full v1-v3 backward-compatible decode), Fiber-aware signed `net_memory_bytes` / `self_memory_bytes` / `max_net_memory_bytes` / `min_net_memory_bytes` analyzer, and strict `has_total_net_memory` / `total_net_memory_comparable` bounds checks on truncated traces.
  - Daemon HTTP API (`/api/traces`, `/api/traces/{id}`, `/api/traces/{id}/chrome-trace`, `/api/compare`) with normalized SQLite `HasMemory` summary flag and JSON `null` fallback, plus `inspector-dump` CLI (`--sort-mem`, memory columns, `--tree`, `--events`, `--compare`).
  - Web UI Memory Flame Graph (`Time` / `Memory Growth` / `Memory Released`) built bottom-up from signed `self_memory_bytes` without sibling cancellation or recursion double-counting, Hotspots `Net`/`Self`/`Growth`/`Released` sorting, Span Inspector Zend Observer `FuncEnd` timing note, Call Tree memory metrics, and Compare signed memory deltas distinguishing `partial (N/A)` from `unavailable (N/A)` (`docs/ck16.md`).
- **CK15 (Async Outbound HTTP Instrumentation - `curl_multi_*`, Guzzle `CurlMultiHandler`, Laravel `Http::pool()`)**:
  - `HttpFlags::Async` (`1 << 3`) in `.itrace` v3 (zero format bump), sweep-line `http_wall_ns` / `max_concurrency` / `async_requests` in `analyze_http()`, and `delta_http_wall_ns` in `compare_traces()`.
  - Zend Observer hooks for `curl_multi_add_handle`, `curl_multi_exec`, `curl_multi_info_read`, `curl_multi_remove_handle`, and `curl_multi_close` with Zend weakref handle tracking (zero UAF, zero message stealing from `curl_multi_info_read`), callback exception detection, and `"async"` field in `inspector_http_requests()`.
  - Daemon `/api/traces/{id}`, `/api/traces/{id}/chrome-trace`, `/api/compare`, and `inspector-dump` CLI support for async HTTP flags, merged HTTP wall time, and peak concurrency.
  - Web UI parallel HTTP swimlanes (up to 12 lanes), async badges across Timeline/Tooltip/Span Inspector/Waterfall, `HTTP Wall Time` + `Peak Concurrency` KPIs in `Network`, and `wall` delta in `Compare`.
  - Extended Laravel 13 HTTP verification (`make test-laravel-http`) with `Http::async()->get()`, `Http::pool()` concurrent fan-out, mixed pool errors, and serial-vs-pool Compare verification (`docs/ck15.md`).
- **CK14 (Synchronous Outbound HTTP Instrumentation - `curl_exec`)**:
  - `.itrace` v3 binary format (`HttpRecordHeader`, `TraceFlags::HttpTruncated`) with full v1/v2 backward-compatible decoding while keeping the 16-byte `Event` struct unchanged.
  - Privacy-first URL sanitizer (`core/src/http_analyzer.cpp`) stripping credentials, query strings, fragments, and redacting sensitive path tokens/keys/emails/JWTs, plus endpoint normalization and repeated-call detection.
  - Zend Observer `curl_exec` hook in `ext/inspector.c` (active in `always_on` and `deep` modes) capturing `DNS / TCP / TLS / TTFB / Download` phase timings, status code, cURL errno, redirects, upload/download bytes, handle/connection reuse, and `/vendor/`-skipping app origin; exposes `inspector_http_requests()`.
  - `inspectord` SQLite schema v4 transactional migration (`http_count`, `http_time_ns`, `http_errors`, `http_repeated_count`), `/api/traces/{id}` HTTP payload, Chrome Trace `HTTP Outbound` track, `/api/compare` HTTP diff, and `inspector-dump --http`.
  - Web UI Timeline `HTTP Outbound` track + phase breakdown Span Inspector, `Network` tab (shortcut `6`) with Chrome DevTools-style waterfall and host/endpoint grouping, `HTTP` quick filter, and Compare HTTP diff table.
  - Controllable Python HTTP/1.1 mock server (`benchmarks/mock_http_server.py`) and 8-route Laravel 13 `curl_exec` verification suite (`make test-laravel-http`, `docs/ck14.md`).
- **CK13 (Real-World Laravel 13 + PHP-FPM + OPcache Integration and Hardening)**:
  - Capture failed `PDO::prepare()` errors (exception, warning, and silent modes) as `QueryOp::Prepare` error records, avoiding stack walks on successful prepares (`ext/inspector.c`, `core/`, `cli/`, `daemon/`).
  - Read `PDOStatement::$queryString` directly in `PDOStatement::execute()` hooks so `PDO::query()` handle reuse and >4096 prepared statements never misattribute or silently drop SQL.
  - Include `buffer_.dropped() > 0` in `Runtime::stats().incomplete` and compute `TraceFlags::Truncated` after pushing `RequestEnd`.
  - Decouple `inspectord` `epoll` I/O from `deserialize_trace`/`analyze_trace`/SQLite writes via a bounded background ingest worker (`256` frames / `128 MiB`) with atomic server stats (`overload_dropped`), `1 MiB` best-effort `SO_RCVBUF`, and synchronized generation-based `DELETE /api/traces` (`Clear`) + SSE purge.
  - Switch `AF_UNIX` client send to progress-based stall timeout (`socket_timeout_ms`) with a per-iteration checked hard deadline (`max(timeout_ms * 10, 100 ms)`) and ceiling-rounded `poll()` wait.
  - Extend `benchmarks/fpm_load.cpp` with `--exact-uri` and standard CGI headers; add `benchmarks/laravel_run.php` and `test-laravel` / `bench-laravel` Makefile targets (`docs/ck13.md`).
- **CK12 (Request Comparison)**:
  - C++20 trace diff engine (`core/include/inspector/compare.hpp`, `core/src/compare.cpp`) with banded exact monotonic SQL call-site alignment, SQL error prioritization, and incomplete-trace status handling.
  - `GET /api/compare?base=<id>&target=<id>` endpoint in `inspectord` with strict `std::from_chars` ID validation.
  - `inspector-dump <base.itrace> --compare <target.itrace>` CLI comparison view.
  - Web UI `Compare` tab (shortcut `5`) with baseline picker, `Swap A <-> B`, SQL Fingerprint Diff, Function Diff, incomplete/mode notices, and exact symbol jump to Timeline.
  - Transactional `PRAGMA user_version` SQLite backfill for `query_errors` and query summary columns.
- **CK10-CK11 (PDO SQL Instrumentation and N+1 Detection)**:
  - Zend Observer hooks for `PDO::prepare`, `PDO::query`, `PDO::exec`, and `PDOStatement::execute`, with prepared statement handle mapping and `/vendor/`-skipping app origin resolution.
  - `inspector_queries()` PHP function and `query_count` / `dropped_queries` in `inspector_status()`.
  - `.itrace` v2 binary format (backward-compatible v1 reader) and `TraceFlags::QueriesTruncated` propagation.
  - Single-pass SQL fingerprinter, duplicate counter, N+1 detector, `inspector-dump --queries`, Chrome Trace SQL track, and Web UI `Database` tab + sub-lane SQL timeline track.
- **CK08-CK09 (HTTP/SSE API and DevTools Web UI)**:
  - Embedded C++20 HTTP/SSE server in `inspectord` (`/api/health`, `/api/traces`, `/api/traces/{id}`, `/api/traces/{id}/chrome-trace`, `/api/events`, `DELETE /api/traces`).
  - Zero-dependency DevTools UI with realtime SSE list, pause/resume stream, quick filters, resizable/collapsible sidebar, Canvas Timeline/Flame Graph (minimap, wheel zoom, `Shift+Wheel` pan, `Shift+Drag` range measurement, Left-Heavy Aggregated Flame, search highlight, color modes, span inspector with call-stack breadcrumbs), Hotspots, virtualized Call Tree, and baseline KPI deltas.
- **CK06-CK07 (Unix Socket Transport, Daemon, and Multi-Worker PHP-FPM)**:
  - Non-blocking fail-open `AF_UNIX` transport (`MSG_NOSIGNAL`, bounded send timeout).
  - `inspectord` epoll collector with `flock` socket ownership guard and batched SQLite WAL ingest.
  - Multi-worker PHP-FPM + OPcache integrity, backpressure, and 1/4/8/16 worker benchmark suite (`benchmarks/fpm_load.cpp`, `benchmarks/fpm_run.php`).
- **CK01-CK05 (Core Engine, Zend Observer Extension, Binary Traces, Analyzer, and Benchmarks)**:
  - Standalone C++20 core (`Event` 16B, pre-allocated `EventBuffer`, open-addressed `SymbolTable`, shadow call stack, Fiber-aware tracing).
  - PHP 8.4 NTS extension (`inspector.so`) with `always_on`, `deep`, and `observer_only` modes.
  - `.itrace` codec, atomic file sink, `TraceAnalyzer` (`wall`, `active`, `suspended`, `observed_self`, `unobserved`), `inspector-dump` CLI, and overhead benchmarks.

[Unreleased]: https://github.com/hohphu8/inspectord/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/hohphu8/inspectord/releases/tag/v0.1.0
