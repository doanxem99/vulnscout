# Implementation: dashboard critique round 2

Plan: `docs/plans/2026-12-10-dashboard-critique-round2.md`
Critique: `.impeccable/critique/2026-12-10T14-11-16Z__src-vulnscout-dashboard-static-index-html.md`
(27/40). Version 0.8.1.

## Shipped

- Zero-scan truth: `/scan` rejects a request with no packages (400). The dashboard blocks an
  empty or comment-only textarea with an inline error, focuses the field, and keeps the
  previous result. Package counts come from `data.packages`; no-match reads
  "No advisory matched 2 packages." and "2 packages checked". Copy-all hides when no fix exists.
- Rank model: packages are numbered 01-n in priority order; advisory records restart at 01
  inside each package. A ledger note states the ordering rule and the package-vs-advisory FIX
  scope.
- Prose authority: the deterministic action prints before any model text; model prose carries a
  `Model summary` label. Prose is withheld when it calls a version at or above the fix
  vulnerable, names a different fixed version, or calls the published fix vulnerable.
- FIX scope: package stamp gains `fixes all N` and a title stating the highest-fix rule.
- Copy feedback: the button label becomes `Copied` for two seconds in place, plus the live
  region.
- Minor set: stable stacked header; Scan above a collapsed `Advanced` group; ask input full
  width at narrow widths; 44px file input and selects; no-match list styled as ledger rows;
  one visible status line; error shown once; markdown asterisks stripped from titles; data
  update time in the limits footer from `/health.data_updated_at`; `Ctrl/Cmd+Enter` scans.
- Package disclosure: concise native name; the copy button moved outside `<summary>`; the
  show/hide affordance is `aria-hidden`.
- `OSVStore.latest_update()` and `/health.data_updated_at`; tests for the empty scan and the
  date.

## Verification

- `206 passed`.
- Empty submit: inline error, textarea focused, no scan, previous result kept.
- No-match `colorama==0.4.6` + `tabulate==0.9.0`: "No advisory matched 2 packages.",
  "2 packages checked · not proof of safety", copy-all hidden, ask hidden.
- Sample scan: packages 01-02, records restart at 01, `fixes all 7` / `fixes all 4`,
  four withheld summaries with specific reasons, copy label changes to `Copied`.
- Lighthouse: accessibility 100, best practices 100, SEO 100; console clean.
- Detector: only the accepted `cream-palette` deviation.
- Desktop 1440 and narrow 500 renders inspected; ask input is a single-line field at 500.
- Data date renders: "Data last updated 12/8/2026, 4:00:29 PM".

## Known limits

- No filter, sort, search or collapse-all; not part of this round.
- The FIX chooser still presents the highest fix only; the rule is now explained instead.
- Screen-reader audio was not tested; the accessibility tree and Lighthouse audit were.
