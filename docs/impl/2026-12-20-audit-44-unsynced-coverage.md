# Implementation: issue #44 — never-synced packages show as clean

Plan: `docs/plans/2026-12-20-audit-44-unsynced-coverage.md`.

## Goal

Track exact `(ecosystem, name, version)` sync coverage and report uncovered packages as `Not checked` instead of `no match`, tripping configured gates.

## Files

- `src/vulnscout/osv_store.py`
- `src/vulnscout/pipeline.py`
- `src/vulnscout/cli.py`
- `src/vulnscout/api.py`
- `src/vulnscout/dashboard/static/index.html`
- Tests listed in the plan.

## Tasks

- [x] Added failing coverage tests (store, pipeline, CLI, API); all 5 failed red with missing method/field and old no-match/gate behavior.
- [x] Added `synced_packages` table, `_record_coverage`, and `unsynced_packages`; coverage recorded on every OSV batch upsert (including empty-result packages).
- [x] Added `ScanResult.not_checked`, excluded unsynced package instances from `no_match`, surfaced CLI `Not checked:` + JSON + gate, API combined `not_checked` + gate count/failure, dashboard gate message.
- [x] Adapted existing no-match/gate tests to seed empty coverage; full suite green.
- [ ] Review, commit, PR.

## Verification

- Targeted 5 new tests: `5 passed` after implementation (red first: 5 failed).
- `pytest -q`: all tests passed, including Playwright; 1 existing Starlette deprecation warning.
- Note: public `record_synced_packages`/`delete_synced_packages` were removed from the first draft as unused until the later sync-cache/partial-sync issue needs them; no dead methods left.
