# Issue #62: guarded dashboard sync

**Goal:** Let dashboard users refresh OSV and KEV data from the rail without dropping to the CLI, with explicit progress/error states and local/offline boundaries preserved.

## Backend

- `src/vulnscout/osv_store.py`
  - Add `OSVStore.synced_ecosystems() -> list[str]` reading `synced_ecosystems`.
- `src/vulnscout/api.py`
  - Add `SyncRequest(requirements_text="", filename=None, kev=True, allow_network=False)` with existing requirements size limit.
  - Add `POST /sync`:
    - Require `allow_network=true` before any download; local mode still allows explicit public OSV/KEV sync because it sends no dependency data.
    - Guard with an in-process lock; concurrent sync returns 409 `A data sync is already running.`
    - Parse optional requirements text/filename to collect supported ecosystems; default `["PyPI"]` when empty; reject unsupported ecosystems.
    - Call `store.sync_ecosystems(ecosystems)` and, when `kev` is true, `store.sync_kev()`.
    - Return `{status, ecosystems, advisories, kev, data_updated_at, notice}`; network failure returns 502 with `Sync failed: ...`.
    - Never sends dependency data to a model; notice says only public OSV/KEV downloads happen.
  - `GET /health` adds `synced_ecosystems` and `kev_count`.
- Tests `tests/test_api.py`: sync PyPI and npm inputs, default PyPI, invalid input 400, network failure 502, health fields.

## Dashboard UI

- `src/vulnscout/dashboard/static/index.html`
  - Replace CLI-only refresh hint with a compact `Advisory data` block in the rail: status line (`#sync-status`), `Refresh data` button (`#sync-button`) using the existing rail outline-control language.
  - Button disabled and labelled `Syncing...` while running; status shows download progress, success counts, or a clear error; `aria-live="polite"`.
  - Send current dependency text/filename to `/sync`; update data date and status from response; update health status on load; show `No advisory data yet` when no update exists.
  - Coarse pointer target 44px, focus-visible, reduced motion respected.
- Tests `tests/test_dashboard_layout.py`: sync control exists, coarse pointer target >=44px, success/error states in browser with mocked `/sync`; existing width sweep remains green.

## Docs and verification

- `README.md`, `docs/ci.md`: document dashboard refresh action and that it downloads public OSV/KEV only.
- `.venv/bin/python -m pytest tests/test_api.py tests/test_dashboard_layout.py -q` -> pass
- `.venv/bin/python -m pytest` -> pass
- `.venv/bin/python -m ruff check src tests` -> pass
- `impeccable detect --json src/vulnscout/dashboard/static/index.html` -> no blocking findings
- `.venv/bin/python -m ruff format --check src/vulnscout/api.py` -> changed production file formatted

## Accepted risks

- `shortcut: sync is serialized per API process with an in-process lock; multiple worker processes could still sync concurrently.`
- `shortcut: dashboard sync refreshes OSV ecosystems from current input plus KEV; EPSS sync remains CLI-only for now.`
- `shortcut: POST /sync has no auth because the API binds to loopback by design; exposing it needs the documented authenticating proxy.`
