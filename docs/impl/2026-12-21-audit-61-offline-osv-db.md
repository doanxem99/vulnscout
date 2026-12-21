# Implementation: issue #61 — offline OSV bulk sync

Plan: `docs/plans/2026-12-21-audit-61-offline-osv-db.md`.

- [x] Added store/CLI/copy tests; red observed missing bulk methods and old copy.
- [x] Added `synced_ecosystems` coverage table, `sync_ecosystem`/`sync_ecosystems` streaming bulk zip ingest/index, CLI bulk sync wiring, and privacy copy updates (sync no longer sends dependency list).
- [x] Targeted 5 tests green; full `pytest -q` and `ruff check src tests` green.
- [ ] Commit, review, PR.

## Verification

- Targeted new tests: 5 passed after red baseline.
- Full suite and ruff clean (1 existing Starlette warning).
