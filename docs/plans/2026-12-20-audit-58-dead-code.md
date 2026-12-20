# Issue #58: Unused code and test-only helpers

**Goal:** Remove verified dead code: `explain_findings`, `app.state.cache` assignment, `bench --json` parser flag, `OSVStore.is_in_kev`, `OSVStore.cache_set`, `pipeline.scan_text`, `pipeline.ask_text`; update tests to use live APIs (`kev_ids`, `cache_set_many`, `scan_packages`, `ask_packages`) or drop wrapper-only tests.

**Verification:** `rg` no leftover references; full `pytest -q`.
