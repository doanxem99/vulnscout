# Issue #61: Offline OSV per-ecosystem database download

**Goal:** Make `vulnscout sync` download public per-ecosystem OSV bulk archives and ingest all advisories/indexes locally instead of querying OSV per package, marking the ecosystem as covered and stopping package-metadata transmission.

## Files/Interfaces

- `src/vulnscout/osv_store.py`:
  - `OSV_BULK_BASE = "https://osv-vulnerabilities.storage.googleapis.com"`; `OSV_BULK_ECOSYSTEMS = ("PyPI", "npm", "Go", "crates.io", "RubyGems", "Packagist")`.
  - `synced_ecosystems(ecosystem TEXT PRIMARY KEY, synced_at TEXT NOT NULL)` table in `init_db`.
  - `sync_ecosystem(ecosystem: str, client: httpx.Client | None = None) -> int`: stream `{base}/{ecosystem}/all.zip` to a temp file, open as zip, parse each `.json` advisory, upsert raw advisory, index every affected package matching ecosystem (normalized name), mark ecosystem coverage after successful ingest. TLS uses default httpx trust.
  - `sync_ecosystems(ecosystems: list[str], client: httpx.Client | None = None) -> int`: dedupe ecosystems, call `sync_ecosystem`, return advisory count.
  - `unsynced_packages`: package is covered when its exact tuple is in `synced_packages` OR its ecosystem is in `synced_ecosystems`.
  - Keep existing `sync_packages` querybatch method for API compatibility/tests; CLI stops using it.
- `src/vulnscout/cli.py`: `_cmd_sync` derives unique ecosystems from source packages and calls `store.sync_ecosystems`; print `Synced N advisories for M ecosystem(s) into DB`.
- `src/vulnscout/api.py`, `cli.py`, `README.md`: update privacy copy — sync downloads public OSV ecosystem archives and does not send the dependency list; online model calls still send question + package names/versions + matched advisories.
- Tests: `tests/test_osv_store.py` bulk zip ingestion/index/coverage + failure not covered; `tests/test_cli.py` sync uses bulk ecosystems; update copy tests where wording changes.

## TDD Tests

1. `test_sync_ecosystems_ingests_bulk_zip_and_marks_ecosystem_covered`: mock zip containing one advisory for two `demo` packages; `sync_ecosystems(["PyPI"])` returns 1, both package names resolve to advisory, unseen PyPI package is covered; request URL ends `/PyPI/all.zip`.
2. `test_sync_ecosystems_failure_does_not_mark_coverage`: HTTP 500 raises and `synced_ecosystems` does not cover ecosystem; package remains unsynced.
3. `test_cli_sync_uses_bulk_ecosystems`: monkeypatch `sync_ecosystems`, normalize requirements to unique PyPI list, verify call and output; no querybatch call.
4. Privacy tests updated: local/online notices say sync downloads public OSV archives without sending dependency list.

## Verification

Targeted red then green; full `pytest -q`; `ruff check src tests`.
