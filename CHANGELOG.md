# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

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
