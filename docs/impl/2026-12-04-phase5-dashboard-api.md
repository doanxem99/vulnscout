# Implementation: phase 5 dashboard and API parity

Plan: `docs/plans/2026-12-04-phase5-dashboard-api.md`
Goal: The API and dashboard accept npm lockfiles and go.sum, expose the gate, and download SBOMs.

## Changes

- `sources.py`: shared `_package_lock_from_document` and `_go_sum_from_text`; new
  `load_dependencies_text(content, filename)` used by the API.
- `api.py`: `filename`, `fail_on` on `/scan`; `not_checked`, `source_kind`, `gate` in the
  response; `filename` on `/ask`; `POST /sbom` for CycloneDX JSON and SPDX text.
- `dashboard/static/index.html`: file picker with filename display, gate selector, gate
  status line, SBOM download buttons, non-PyPI ecosystem stamps, not-checked note.
- README API section; version `0.5.0`.

## Tasks

- [x] Text loaders (`pytest tests/test_sources.py -q`) — 24 passed.
- [x] API scan parity (`pytest tests/test_api.py -q`) — 15 passed.
- [x] SBOM endpoint (`pytest tests/test_api.py -q -k sbom`) — passed.
- [x] Dashboard controls (`pytest tests/test_api.py -q`) — static assertions pass; Node
  `--check` parses the extracted script.
- [x] Finish: 162 passed; detector reports only the pinned bone palette; live browser run
  uploaded a package-lock, gate failed at high with 2 findings, npm stamp shown,
  `Not checked` shown, CycloneDX download produced a 3.8 KB file via `POST /sbom` (200, 68 ms).

## Risks

- `shortcut:` The dashboard sends full lockfile text to the local API; that is fine on
  localhost, and online mode still sends only the question and matched advisories.
- The reusable workflow and API are still unauthenticated by design.

## Review round

- Independent review: 8 findings, 0 P0, 1 P1. Fixed the P1 (Ask lost the filename, so npm and
  Go questions re-parsed as requirements) and the P2s: scanned inputs now update only on
  success, the file picker drops unsupported `.toml`/`.lock`, and a late file read cannot
  overwrite a newer selection. Added tests for unknown gate level (422), `/sbom` never
  calling the model, Ask with a lockfile filename, and unknown-filename fallback.
- Deferred P3: a scripted browser interaction test (the live browser run covers it), since
  Playwright is not part of the pytest environment.
- 165 tests pass; detector reports only the pinned bone palette.

## Post-release fix (0.5.1)

Recording the dashboard demo exposed a real layout bug: the sticky rail had `min-height: 100vh`
and grew with its content, so on an 800 px window its bottom controls, including the scan
button, were unreachable. The rail now has `height: 100vh` and scrolls internally; below
900 px it returns to static flow. The export buttons also gained a visible
`CycloneDX SBOM downloaded` confirmation for the same demo. Tests assert both the rail rule
and the status element.
