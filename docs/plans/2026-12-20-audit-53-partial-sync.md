# Issue #53: One failed download loses the whole sync

**Goal:** When an advisory full-record GET fails during sync, persist successfully fetched records and coverage for unaffected packages, remove coverage for failed packages, and raise an `httpx.HTTPError` (CLI exit 2) naming the failure count.

## Files/Interfaces

- `src/vulnscout/osv_store.py`: `_store_full_records` catches per-ID `httpx.HTTPError`, omits failed stubs from upsert, returns `(stored, failures, failed_packages)`; `sync_packages` calls `delete_synced_packages(failed_packages)` (restore method), runs stale reconcile, then raises `httpx.HTTPError` with failure count if any.
- `tests/test_osv_store.py`: failed second record leaves first persisted, raises, failed package not covered.

## Test (red first)

`tests/test_osv_store.py::test_partial_sync_stores_successful_records_and_raises`: two packages/stubs, second GET returns HTTP 500; `sync_packages` raises `httpx.HTTPError`; first advisory exists in store; failed package remains in `unsynced_packages`.

## Verification

Targeted red then green; full `pytest -q`.
