# Security Policy

## Scope and threat model

`inspector-php` is designed as a **local-first development tool**.

- `inspectord` binds to `127.0.0.1:9090` by default and does not implement authentication or TLS. Do not expose the HTTP/SSE port to untrusted networks.
- Captured traces contain function names, file paths, request URIs, and raw PDO SQL strings (including literal values before fingerprinting) stored locally in SQLite or `.itrace` files.
- Do not enable `inspector.enabled=1` on production environments handling sensitive user data, credentials, or regulated PII.

## Supported versions

This project is currently in pre-1.0 active development on the `main` branch. Security fixes are applied to `main`.

## Reporting a vulnerability

If you find a security issue (such as memory corruption in the C/C++ extension or daemon, path traversal in static asset serving, or SQL injection in storage queries), please avoid opening a public issue before coordination.

Instead, use GitHub's private vulnerability reporting on this repository (`Security` tab -> `Report a vulnerability`) and include:

- Affected component (`ext/`, `core/`, `daemon/`, `cli/`, or `ui/`) and commit SHA
- Minimal reproduction steps or proof-of-concept trace/script
- Impact assessment

We aim to acknowledge reports within 5 days and coordinate a fix before public disclosure.
