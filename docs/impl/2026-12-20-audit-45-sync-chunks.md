# Implementation: issue #45 — chunk sync queries

Plan: `docs/plans/2026-12-20-audit-45-sync-chunks.md`.

- [x] Added failing `test_sync_chunks_queries_at_1000`; red observed `[1001] != [1000, 1]`.
- [x] Added `SYNC_BATCH_LIMIT = 1000` chunk loop in `sync_packages`; targeted test and full `pytest -q` green.
- [ ] Commit, review, PR.

## Verification

- Targeted red: `assert [1001] == [1000, 1]` failed.
- Targeted green: `1 passed`.
- Full `pytest -q`: all tests passed (1 existing Starlette deprecation warning).
