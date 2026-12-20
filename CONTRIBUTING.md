# Contributing to inspector-php

Contributions, bug reports, benchmarks, and edge-case reproductions are welcome.

## Development environment

Install system dependencies on Ubuntu/Debian:

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake ninja-build autoconf libsqlite3-dev \
  php8.4-cli php8.4-dev php8.4-fpm php8.4-sqlite3 php8.4-opcache
```

Node.js (optional, recommended for `node --check ui/app.js`) is used only for syntax checking the vanilla JS frontend. The UI itself has no build step or npm dependencies.

## Architecture rules

1. **Keep `core/` independent of Zend Engine**: `core/` must compile and pass tests as a standalone C++20 library without PHP headers. All Zend API access stays in `ext/inspector.c` and crosses into C++ through the `noexcept` `extern "C"` boundary in `ext/inspector_bridge.cpp`.
2. **Never let C++ exceptions cross into Zend**: every function in `ext/inspector_bridge.cpp` must be `noexcept` and catch exceptions internally.
3. **Fail open on runtime errors**: daemon outages, full buffers, or allocation failures must never break or stall the PHP request. Mark traces incomplete/truncated and continue safely.
4. **Zero-dependency Web UI**: keep `ui/` plain HTML, CSS, and JavaScript served directly by `inspectord` with no bundler required.

## Code style

- C++20 code follows `.clang-format` (4-space indent, 100-column limit, `-Wall -Wextra -Wpedantic -Werror`).
- Avoid `assert()` in C++ tests because `RelWithDebInfo` builds with `-DNDEBUG`; use the `CHECK(...)` macro in `core/tests/core_test.cpp` and `daemon/tests/daemon_test.cpp`.
- Keep documentation concise and factual.

## Verification before opening a PR

Run the full local test matrix:

```bash
make test          # RelWithDebInfo CTest + ASan/UBSan/LSan CTest + PHPT suite
make test-fpm      # Multi-worker PHP-FPM + OPcache integrity and backpressure tests
node --check ui/app.js
git diff --check
```

If you change hot-path code in `core/` or `ext/`, also run:

```bash
make bench
```

## Commit and pull request guidelines

- Split unrelated changes into logical commits by layer (for example: `core:`, `ext:`, `daemon:`, `cli:`, `ui:`, `docs:`).
- Add unit tests (`core_test.cpp`, `daemon_test.cpp`) or PHPT tests (`ext/tests/`) for every bug fix or behavior change.
- Fill out the pull request checklist in `.github/PULL_REQUEST_TEMPLATE.md`.
