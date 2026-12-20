## Summary

- What changed and why:

## Testing

Check all that were run locally:

- [ ] `make test-core` (RelWithDebInfo CTest)
- [ ] `make test-core-asan` (ASan + UBSan + LSan)
- [ ] `make test-ext` (PHPT suite)
- [ ] `make test-fpm` (multi-worker PHP-FPM integrity and backpressure)
- [ ] `node --check ui/app.js` (if `ui/` changed)
- [ ] `git diff --check`

## Notes

- Any trace format, SQLite schema migration, or overhead benchmark notes:
