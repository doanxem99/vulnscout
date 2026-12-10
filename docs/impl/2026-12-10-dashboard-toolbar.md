# Implementation: ledger toolbar and fix choice

Plan: `docs/plans/2026-12-10-dashboard-toolbar.md`
Version 0.9.0.

## Shipped

- Toolbar above the ledger: package search, severity filter (all / KEV / critical / high+ /
  medium+), sort (priority / name / most advisories), `Expand all` / `Collapse all`, and a
  live `Showing N of M packages` count. Package numbers keep their priority position under
  any sort. An empty result shows a specific message.
- Per-package fix choice: `Use minimum` / `Use highest` appears only when the two differ.
  Minimum is the fix of the package's top-ranked advisory (`clears top issue`); highest
  clears every advisory (`clears all N`). The FIX stamp, copy, and copy-all follow the
  selection; the summary says `Highest safe fix` so it never contradicts a local choice.
- Automated accessibility contract: `tests/test_dashboard_a11y.py` parses the page and checks
  language, viewport, meta description, labels for every control, button names, live regions,
  `aria-labelledby` targets, images, and the script's busy/ARIA hooks. Lighthouse remains the
  rendered check; spoken screen-reader audio is still untested.
- Toolbar and action styles at 44px; fix toggle and copy stack in the package action column.

## Verification

- `212 passed`.
- Live: search `req` shows requests as `02`; KEV filter shows only pyspark; empty search shows
  `Showing 0 of 2`; name sort is jinja2/pyspark/pyyaml/requests/urllib3; advisory sort is
  urllib3/pyspark/jinja2/requests/pyyaml; expand/collapse toggles all rows.
- Fix toggle: pyspark `FIX 3.4.4 / clears all 7` switches to `FIX 3.1.3 / clears top issue`,
  button flips to `Use highest`, copy label shows `Copied`.
- Lighthouse accessibility 100, best practices 100, SEO 100, no failures; console clean.
- Detector: only the accepted `cream-palette` deviation.
- Desktop 1440 toolbar is one row; narrow render inspected.

## Known limits

- Filters and fix choices are client-side and reset on reload.
- Spoken screen-reader audio still needs a human NVDA/VoiceOver pass.
- Sort by name uses the browser locale.
