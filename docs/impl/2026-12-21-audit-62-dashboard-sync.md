# Implementation: issue #62 dashboard sync

**Goal:** Add guarded `POST /sync` and a compact rail refresh control with progress/error states, preserving local/offline boundaries.

**Plan:** `docs/plans/2026-12-21-audit-62-dashboard-sync.md`

## Files

- `src/vulnscout/osv_store.py`: `synced_ecosystems()`.
- `src/vulnscout/api.py`: `SyncRequest`, `POST /sync`, health sync metadata, in-process lock.
- `src/vulnscout/dashboard/static/index.html`: Advisory data block, sync button/status, fetch/update logic.
- `tests/test_api.py`, `tests/test_dashboard_layout.py`: backend and browser coverage.
- `README.md`, `docs/ci.md`: document dashboard refresh behavior.

## Interfaces

- `POST /sync` request `{requirements_text?: str, filename?: str | None, kev?: bool, allow_network: bool}`; `allow_network` must be true.
- Response `{status, ecosystems, advisories, kev, data_updated_at, notice}`.
- `GET /health` adds `synced_ecosystems: list[str]`, `kev_count: int`.
- Dashboard `#sync-button`, `#sync-status`.

## Tasks

- [x] Write failing API and dashboard tests; observed 404 `/sync`, missing health fields, and missing `#sync-status`.
- [x] Implement backend sync and health fields; targeted API tests green.
- [x] Implement rail UI and JS; browser tests green; run impeccable detector.
- [x] Run full tests, ruff, docs; record verification.

## Verification output

- Targeted: `.venv/bin/python -m pytest tests/test_api.py tests/test_dashboard_layout.py -q` -> all pass.
- Full: `.venv/bin/python -m pytest` -> **297 passed, 1 pre-existing Starlette warning**.
- Lint: `.venv/bin/python -m ruff check src tests` -> `All checks passed!`.
- Format: new lines in `api.py` formatted; existing pre-existing format diffs remain.
- Impeccable detector: only the documented deliberate `cream-palette` warning (DESIGN.md known deviation); no new findings.
- Review fix: `POST /sync` requires explicit `allow_network=true`; dashboard sends it only on the explicit Refresh data click. Local mode still permits public OSV/KEV sync because no dependency data leaves the machine; initial rail copy now says model calls stay local.
- Responsive browser sweep now includes 375, 768, 1280, 1440px plus 320/390/640/1024/1920; coarse pointer includes `#sync-button` at 44px.

## Accepted risks

- `shortcut: sync is serialized per API process with an in-process lock; multiple worker processes could still sync concurrently.`
- `shortcut: dashboard sync refreshes OSV ecosystems from current input plus KEV; EPSS sync remains CLI-only for now.`
- `shortcut: POST /sync has no auth because the API binds to loopback by design; exposing it needs the documented authenticating proxy.`
