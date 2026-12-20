# Implementation: issue #53 — partial sync persistence

Plan: `docs/plans/2026-12-20-audit-53-partial-sync.md`.

- [x] Added failing partial sync test; red observed first good advisory not persisted.
- [x] `_store_full_records` catches per-record HTTP errors, persists successful records, omits failed stubs, returns failures/failed packages; `sync_packages` deletes failed coverage, reconciles, then raises `httpx.HTTPError` naming failure count.
- [x] Targeted + full `pytest -q` green (1 existing Starlette warning).
- [ ] Commit, review, PR.
