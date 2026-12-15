# Implementation: dashboard critique round 3

Plan: `docs/plans/2026-12-15-dashboard-critique-round3.md`. Version 0.9.1.

## Fixed

- Below 640px the package line and header stack into one column; fix stamp and scope note
  wrap on their own line, actions sit in a row below. Record bodies allow long tokens to
  break. 390px and 500px render with no horizontal scroll; `pyspark` stays on one line.
- Minimum choice now reads `fixes 1 of 7; 6 open`. The ledger note follows the active sort
  and says `Package FIX shows the selected fix` when any package uses minimum.
- Filter/sort/fix rebuilds no longer replay the KEV fresh cue; selecting a fix keeps focus
  on the new toggle, announces the new fix through the status region, and clears `is-fresh`.
- Toolbar: heading, detail and `Showing N of M packages` share the flagged-package scope;
  mixed scans read `5 of 6 packages with findings`. Severity options name packages.
  `Clear filters` resets search and severity; expand/collapse disables at zero rows.
- Search placeholder uses `--ink-soft` (8.76:1).

## Verification

- `212 passed`.
- Live: toggle minimum → note updates, scope `fixes 1 of 7; 6 open`, focus on
  `fix-toggle`, zero fresh marks, status `pyspark fix set to 3.1.3 (minimum).`; sort note
  changes; zero filter disables toggle and shows Clear filters, which restores 2 of 2.
- Playwright at 390 and 500: scrollWidth equals viewport; package name height 24px.
- Lighthouse 100/100/100, no failures; console clear; detector unchanged.

## Follow-up 0.9.2

- The note under the dependency textarea now follows the input: sample pins at first load,
  `Loaded from <file>.` after a picker upload, `Using pasted text.` after editing. Previously
  it still claimed sample pins were loaded while a lockfile was shown.
