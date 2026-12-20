# inspector-php

Local-first runtime inspector for PHP built as a C/C++20 extension and an external daemon.

Goal: keep runtime overhead low enough that the extension can stay enabled during daily local development.

## Layout

- `core/`: C++20 runtime library (no Zend dependency). Built with CMake as a static PIC library (`libinspector_core.a`).
- `cli/`: C++20 CLI tools (`inspector-dump`) for reading `.itrace` files.
- `daemon/`: C++20 `inspectord` Unix socket collector, SQLite WAL storage, and embedded HTTP/SSE server.
- `ui/`: Zero-dependency DevTools Web UI (realtime request list, Canvas timeline/flame graph, hotspots, call tree).
- `benchmarks/`: C++ core microbenchmarks, PHP overhead suite, and CK07 multi-worker PHP-FPM harness.
- `ext/`: PHP extension (`inspector.so`). Thin C layer for Zend Engine hooks, bridged to `core/` via a `noexcept` `extern "C"` boundary.
- `docs/`: checkpoint notes and benchmark logs.

## Requirements

- PHP 8.4 NTS with development headers (`php8.4-cli`, `php8.4-dev`)
- C++20 compiler (`g++` >= 11 or `clang++` >= 14)
- `cmake`, `ninja`, `make`, `autoconf`

## Build and test

```bash
make all
make test
```

Individual targets:

```bash
make core            # Build libinspector_core.a (RelWithDebInfo)
make test-core       # Run C++ unit tests
make test-core-asan  # Run C++ unit tests with ASan and UBSan
make ext             # Build ext/modules/inspector.so
make test-ext        # Run PHPT test suite
make test-fpm        # Run CK07 multi-worker PHP-FPM integrity and backpressure tests
make bench           # Run C++ core microbenchmarks and PHP overhead benchmarks
make bench-fpm       # Run CK07 PHP-FPM + OPcache multi-worker verification and benchmarks
```

Load the extension manually:

```bash
php8.4 -d extension=ext/modules/inspector.so --ri inspector
php8.4 -d extension=ext/modules/inspector.so -d inspector.enabled=1 -r 'var_dump(inspector_status());'
```

## INI directives

| Directive | Default | Scope | Description |
|---|---|---|---|
| `inspector.enabled` | `0` | `SYSTEM` | Enable event recording and Zend Observer registration |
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
