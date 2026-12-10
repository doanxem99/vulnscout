# Plan: ledger toolbar and per-package fix choice

Date: 2026-12-10
Status: implemented in 0.9.0; see `docs/impl/2026-12-10-dashboard-toolbar.md`.

## Goal

Close the two documented dashboard gaps without changing the ledger world:
- find, filter, sort, expand/collapse packages;
- choose, per package, the highest published fix or the minimum fix for the top issue,
  with copy following the choice;
- add automated markup/ARIA contract tests.

## Design

- Toolbar above the ledger, visible after the first scan: package search, severity filter
  (all / KEV / critical / high+ / medium+), sort (priority / name / most advisories),
  collapse-all toggle, and a live "showing N of M packages" count.
- Package numbers stay tied to full priority order, not the filtered position.
- Fix choice: package row keeps the non-interactive FIX stamp and a scope note; a
  `Use minimum` / `Use highest` button sits with Copy in the package action column. Minimum
  means the fix of the package's top-ranked advisory; highest clears every advisory. Copy
  and copy-all use the selected value.
- No new backend fields; all data already exists in findings.

## Files

- `src/vulnscout/dashboard/static/index.html`: toolbar markup, controls, filter/sort/render
  split, fix-choice state, copy wiring, styles.
- `tests/test_api.py`: dashboard token additions.
- `tests/test_dashboard_a11y.py`: stdlib HTML contract (labels, live regions, landmarks,
  language, viewport, no images without alt, JS ARIA strings).
- `DESIGN.md`: toolbar, fix choice, numbering.
- `docs/impl/2026-12-10-dashboard-toolbar.md`.

## Verification

`pytest -q`; live scan: search, KEV filter, sort, collapse-all, per-package fix switch and
copy text; Lighthouse accessibility; detector; 1440 and 500 renders.

## Non-goals

Global fix mode, server-side filtering, recorded screen-reader audio.
