# Issue #44: Never-synced packages show as clean

**Goal:** A scan must not report packages as clean when their exact version was never synced into the local OSV store.

**Architecture:** Add a `synced_packages` table to `OSVStore`. Record coverage when an OSV batch is upserted (which is the final step of `sync_packages` and direct fixture seeding), then check coverage in `scan_packages`. Surface uncovered packages as `not_checked` in CLI/API/dashboard, exclude them from `no_match`, and trip a configured gate.

## Files

- `src/vulnscout/osv_store.py`: `synced_packages` table, `_record_coverage`, `unsynced_packages`; record coverage in `upsert_advisories_from_osv_batch`.
- `src/vulnscout/pipeline.py`: `ScanResult.not_checked`; `scan_packages` populates unsynced labels and excludes them from `no_match`.
- `src/vulnscout/cli.py`: print `Not checked:` lines, include `not_checked` in JSON, trip `--fail-on` gate.
- `src/vulnscout/api.py`: `not_checked` includes unsynced packages; gate fails and reports count.
- `src/vulnscout/dashboard/static/index.html`: gate text names unsynced packages.
- Tests: `tests/test_osv_store.py`, `tests/test_pipeline.py`, `tests/test_cli.py`, `tests/test_api.py`.

## Interfaces

- `synced_packages(ecosystem TEXT, package_name TEXT, version TEXT, synced_at TEXT, PRIMARY KEY (ecosystem, package_name, version))`.
- `_record_coverage(conn, packages, now) -> None`, `unsynced_packages(packages) -> list[Package]` preserving input order and using normalized names.
- `ScanResult.not_checked: list[str] = field(default_factory=list)`; labels `f"{name} {version} (not synced)"`.
- CLI JSON includes `not_checked`; API combines `source.skipped + result.not_checked`; API gate dict includes `not_checked` count.

## Tests (red first)

1. `tests/test_osv_store.py::test_sync_coverage_tracks_exact_versions`: upserting `demo==1.0.0` covers that tuple; querying `demo==2.0.0` returns it unsynced.
2. `tests/test_pipeline.py::test_scan_reports_unsynced_packages_and_excludes_no_match`: empty DB scanning `django==1.11.0` returns `not_checked == ["django 1.11.0 (not synced)"]` and `no_match == []`; seeded requests finding still appears while unsynced flask is listed `not_checked`.
3. `tests/test_cli.py::test_cli_gate_trips_on_unsynced_package`: `--fail-on any` on a never-synced package exits 1 and prints `Not checked`; JSON includes `not_checked`.
4. `tests/test_api.py::test_api_scan_gate_fails_on_unsynced_package`: response has unsynced label, `no_match == []`, `gate.failed is True`, `gate.not_checked == 1`.
5. Existing no-match tests seed empty coverage rows so they still test genuine no-match behavior.

## Verification

- `pytest tests/test_osv_store.py tests/test_pipeline.py tests/test_cli.py tests/test_api.py -q` red then green.
- `pytest -q` (all tests, including Playwright).
- `ruff check src tests` unavailable until #60; no new lint issues.
