# Implementation: dashboard critique fixes

Plan: `docs/plans/2026-12-09-dashboard-critique-fixes.md`
Critique: `.impeccable/critique/2026-12-09T14-49-11Z__src-vulnscout-dashboard-static-index-html.md`
(25/40, Acceptable). Version 0.8.0.

## Shipped

- Package layer: one row per package with installed version, worst severity or KEV stamp,
  advisory count, the highest published fix, a copy button, and a native `<details>`
  expansion to the advisory records. The best-ranked package opens by default; the rest stay
  collapsed. Package order follows the best advisory rank.
- Fix truth: each record prints the advisory `fixed_version` as a `FIX` stamp. The action
  line is always deterministic (`Upgrade to X or later` / no-fix guidance). Model prose is
  suppressed when its claimed fix is below the advisory fix; refused output prints
  `Deterministic fallback: model output withheld`.
- Two-phase scan: `explain: false` returns deterministic matches first, then the UI requests
  prose. Status names `Matching` then `Writing explanations`; `Stop explanations` aborts the
  second request and keeps matches. `aria-busy` and a stale note cover the running scan.
- Summary: one sentence naming the exploited package and the upgrade, one detail line with
  package/advisory/fix counts. `No gate set` replaces silent gate absence. Ask box hidden
  until findings exist.
- Copy all upgrades; per-package copy; SBOM moved below results; limits text from the API,
  including explanation truncation.
- A11y: placeholder contrast, visible heading focus, spaces in accessible labels, advisory
  links named per advisory, 44px controls, one treatment for moderate/medium, error focus and
  retry, reduced-motion KEV fill without an opacity fade.
- Polish: no stray hairlines, shorter rail lede, `Full explanation` label, favicon, meta
  description, `<noscript>`, sample-data note, 12px minimum micro-labels.
- `api.py`: `ScanRequest.explain` (default true) so the deterministic phase exists.
- `DESIGN.md`: package layer, fix stamp, copy action, scan phases, motion and type updates.

## Verification

- `205 passed` on Python 3.12.
- Live scan, `examples/requirements.vulnerable.txt`: 5 packages, 28 findings, package layer,
  one open package, 28 advisory records, deterministic action lines, one refused fallback.
- Error path: invalid operator focuses the alert, exposes `Try again`, keeps previous
  results; retry recovers.
- Copy: `Copied 5 upgrade lines` and per-package copy without toggling the disclosure.
- Lighthouse: accessibility 100, best practices 100, SEO 100 at desktop; clean console.
- Detector: only the accepted `cream-palette` deviation remains. Overlay: only the same.
- Desktop 1440 and narrow 500 renders inspected from a captured DOM snapshot.

## Verified after release

- Stop control: a page-local MutationObserver clicked `Stop explanations` the moment it
  appeared. The explanation request aborted; all 28 records and 5 packages stayed, all 28
  pending placeholders became "Explanation stopped. Matching data only.", `aria-busy` cleared,
  and the status read "Explanations stopped. Matches stay on screen." No console errors.
- Keyboard order (Chrome DevTools Protocol, trusted Tab events): focus starts on the results
  heading, then the package summary, its copy button, and each advisory link inside the opened
  package. Reference links announced as "Reference for GHSA-…", not a repeated label.

## Known limits

- Data freshness is still absent: `GET /health` and `/scan` do not expose the last sync time, so
  there is nothing to verify. This is a missing feature, not an unverified claim.
- Localization and 200% zoom were not exercised; the layout was inspected at 1440 and 500 CSS
  pixels only.
