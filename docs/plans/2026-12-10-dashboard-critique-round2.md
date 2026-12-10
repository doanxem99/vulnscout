# Plan: dashboard critique round 2 fixes

Date: 2026-12-10
Status: implemented in 0.8.1; see `docs/impl/2026-12-10-dashboard-critique-round2.md`.

Source: `.impeccable/critique/2026-12-10T14-11-16Z__src-vulnscout-dashboard-static-index-html.md`
(27/40).

## Fixes

1. Zero-scan truth
   - API rejects a scan with no packages (400, plain message); dashboard blocks submit on empty
     input with an inline hint and keeps the previous result.
   - Package counts come from `data.packages`, not from findings. No-match copy reads
     "N packages checked, no advisory matched".
   - `Copy all upgrades` hidden when no package has a published fix.
2. Rank model
   - Packages numbered 01-n; advisories numbered within their package. One ledger note states
     the ordering rule.
3. Prose authority
   - Deterministic FIX/action printed before any model text; model paragraph carries a
     `Model summary` label.
   - Withhold prose when it claims a version at or above the fix is vulnerable, when it names a
     different fixed version, or when it says a fixed version "is now vulnerable".
4. FIX scope
   - Package row: `FIX x.y.z` with `fixes all N`; title states the highest-fix rule.
   - Ledger note: package FIX is the highest published fix, each advisory shows its minimum.
5. Copy feedback
   - Button label becomes `Copied` for 2s; live region unchanged.
6. Minor set
   - Stable stacked header; scan action above advanced fields; advanced fields collapsed.
   - Ask input full width in the narrow column; 44px file input and selects.
   - No-match list styled as ledger rows; one status line; error message appears once.
   - Strip markdown asterisks from advisory titles.
   - Data freshness: `OSVStore.latest_update()` + `/health.data_updated_at`, shown in the limits
     footer.
   - `Ctrl/Cmd+Enter` submits the scan.
   - Package disclosure gets a concise `aria-label`; copy button moves outside `<summary>`.

## Verification

`pytest -q`; API tests for empty scan, health date, and dashboard tokens; live scan; empty
submit blocked; no-match count; rank numbering; copy label; Lighthouse accessibility; detector;
desktop and narrow renders.

## Non-goals

Filter/sort/search, a minimal/highest fix chooser, screen-reader audio testing.
