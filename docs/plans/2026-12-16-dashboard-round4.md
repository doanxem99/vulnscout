# Plan: dashboard critique round 4 (0.9.2 score)

Date: 2026-12-16
Status: approved by the user (fix the 2 P1s + P2s; keep `Use minimum` with computed count).

Source: `.impeccable/critique/2026-12-16T14-55-53Z__src-vulnscout-dashboard-static-index-html.md` (28/40).

## P1

1. Package actions precede records in DOM and visual order. Replace native `<details>` with an
   explicit header + records list: header holds name, stamps, FIX and the `Show`/`Hide`,
   `Use minimum`/`Use highest`, and `Copy` buttons; records follow in a sibling `<ol hidden>`.
   Open state lives in JS per package key, survives filter/sort/fix rebuilds, and resets on a
   new scan (package 1 open).
2. Minimum-fix count is computed, not assumed: count advisories whose `fixed_version <= candidate`.
   Scope note prints `clears all N`, `fixes X of N; Y open`, or the single-advisory form.
   Toggle stays `Use minimum` / `Use highest`.

## P2

3. Summary says `Highest published fix: X.` (no "safe", no direct instruction conflict).
4. Mixed no-match summary uses the flagged count: `4 findings across 1 of 4 packages.`
5. Unpinned-line API errors strip the server path and say `pin it with ==`; CLI keeps its hint.

## Verification

- API test for the sanitized unpinned detail; full pytest.
- Playwright: DOM order (buttons before records), Tab order, 390 layout, min-fix note
  `fixes 3 of 7; 4 open`, summary text, mixed no-match summary, zero-row toggle label, open
  state preserved across filter/fix.
- Lighthouse 100; detector unchanged; manual screenshots optional.
