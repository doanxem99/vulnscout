# Issue #45: Sync fails above 1,000 packages

**Goal:** `OSVStore.sync_packages` must split OSV querybatch requests into chunks of at most 1,000 packages and join results in order.

**Files:** `src/vulnscout/osv_store.py`, `tests/test_osv_store.py`.

**Interface:** `SYNC_BATCH_LIMIT = 1000`; in `sync_packages`, loop `range(0, len(packages), SYNC_BATCH_LIMIT)`, POST one `{"queries": [...]}` per chunk, call `_fetch_remaining_pages` per chunk, concatenate results before `_store_full_records`/`_reconcile_stale`.

**Test (red first):** `tests/test_osv_store.py::test_sync_chunks_queries_at_1000`: `MockTransport` captures request bodies for 1,001 packages returning empty results per query; assert POST batch sizes are `[1000, 1]`, no install/GET URLs hit, and all 1,001 packages become covered.

**Verification:** targeted test red then green; `pytest -q`; no version bump (batch released later).
