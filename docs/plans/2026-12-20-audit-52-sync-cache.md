# Issue #52: Every sync downloads every advisory again

**Goal:** Skip full-record GETs when a querybatch stub's `modified` matches the stored advisory's `modified`; fetch stale advisory refreshes concurrently.

## Files/Interfaces

- `src/vulnscout/osv_store.py`: add `_stored_raw_records(ids) -> dict[id, dict]`; in `_store_full_records`, compare stub `modified` with stored raw `modified`, fetch only new/changed IDs, reuse stored raw for unchanged stubs; parallelize `_reconcile_stale` GETs with existing `ThreadPoolExecutor`, then apply DB updates sequentially.
- `tests/test_osv_store.py`: test cache hit/miss across identical and changed-modified syncs.

## Test (red first)

`tests/test_osv_store.py::test_sync_reuses_unchanged_stub_and_fetches_modified`: MockTransport POST returns stub with `modified`; GET returns full record with same `modified`; first sync GET 1, second identical sync GET still 1 (total), third sync with changed stub modified GET total 2.

## Verification

Targeted red then green; full `pytest -q`.
