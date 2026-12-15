# Plan: dashboard critique round 3 fixes

Date: 2026-12-15
Source: re-score of 0.9.0, 27/40 (`.impeccable/critique/2026-12-15...`).

## P1

1. Narrow ledger collapse (390px/500px): stack package header and actions into one
   column below 640px; drop nowrap on the scope note; wrap long tokens in record bodies.
2. Minimum-fix state: scope note reads `fixes 1 of N; N-1 open`; ledger note is
   state-aware (selected fix vs highest, active sort); summary keeps `Highest safe fix`.
3. Rebuild focus and KEV cue: only scan renders add `is-fresh`; fix toggle restores focus
   to the replacement control and announces the new fix.

## P2 (same pass)

4. Toolbar scope and counts: heading/detail/toolbar use consistent scopes; severity options
   name packages; `Clear filters` button; expand/collapse disabled at zero rows.
5. Search placeholder contrast at 4.5:1.

## Verification

Tests, live toggle/focus/note checks, 390/500 Playwright measurements, Lighthouse 100,
detector unchanged.
