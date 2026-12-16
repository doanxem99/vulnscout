# Implementation: dashboard critique round 4

Plan: `docs/plans/2026-12-16-dashboard-round4.md`. Version 0.9.3.

## Goal

Resolve the two P1s and three P2s from the 0.9.2 critique: action/record order, true minimum-fix
coverage, summary wording, mixed no-match count, and safe API error text.

## Files

- `src/vulnscout/dashboard/static/index.html`: explicit package disclosure, computed coverage,
  state phrasing, summary counts, open-state map.
- `src/vulnscout/api.py`: sanitize `RequirementParseError` detail for API clients.
- `tests/test_api.py`: unpinned API error test; dashboard token updates.
- `docs/impl/2026-12-16-dashboard-round4.md`, `docs/plans/2026-12-16-dashboard-round4.md`,
  `DESIGN.md`.

## Interfaces

- JS `fixCoverage(group, candidate) -> { cleared, open }`.
- JS `openPackages` map keyed by `group.key`; `render()` clears it; toggle flips key.
- API helper `_client_error(exc) -> str`.

## Tasks

- [x] API unpinned error test written red, then `_client_error` added; test passes.
- [x] Explicit package header/actions before records; `openPackagesState` map; Show/Hide button
  with `aria-expanded`/`aria-controls`; collapse-all updates the map; zero rows read Expand all.
- [x] `fixCoverage` / `coverageNote` count advisories with `fixed_version <= candidate`;
  minimum on pyspark reads `fixes 3 of 7; 4 open`.
- [x] Summary reads `Highest published fix` from the highest fix; mixed no-match reads
  `4 findings across 1 of 4 packages.`
- [x] Playwright verification: header/actions precede records; buttons before record links;
  fix toggle keeps focus and open state across search; 390 has no overflow, name one line,
  actions above records, 44px toggle; zero filter disables toggle showing Expand all.
- [x] Lighthouse accessibility 100, best practices 100, SEO 100, no failures; console clean.

## Verification

`213 passed`; Playwright checks listed above pass; Lighthouse 100/100/100; detector unchanged
(one accepted `cream-palette`).

## Risks

- Disclosure is now a custom button + hidden list; keyboard and screen reader semantics rely on
  `aria-expanded` / `aria-controls`.
- Minimum fix still means the top-ranked advisory's fix, now stated accurately.
