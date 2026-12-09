# Plan: dashboard critique fixes (all findings)

Date: 2026-12-09
Status: implemented in 0.8.0; see `docs/impl/2026-12-09-dashboard-critique-fixes.md`.

Source: Impeccable critique 25/40 at
`.impeccable/critique/2026-12-09T14-49-11Z__src-vulnscout-dashboard-static-index-html.md`.

## Decisions

- Hybrid tone: keep the record-book visuals; status, gate and error copy use developer words.
- Package decision layer first; advisory records become the expanded detail.
- Two-phase scan: render deterministic matches, then fill model prose. No invented progress.
- Backend gains one request field, `explain`, so the UI can request the deterministic phase
  without model work. Existing CLI/API clients keep the default.

## Changes

`src/vulnscout/api.py`
- `ScanRequest.explain: bool = True`; `/scan` passes it to `scan_packages`.
- Test: `/scan` with `explain: false` returns findings and zero explanations.

`src/vulnscout/dashboard/static/index.html`
- Package layer: one row per package, `name version -> FIX`, advisory count, worst severity,
  KEV badge, native `<details>` expansion to the advisory records. Package order by best rank.
- Fix truth: advisory `fixed_version` becomes the authoritative `FIX` stamp; model prose is
  labelled and suppressed when `explanation.fixed_version` disagrees; `refused` output prints
  `Deterministic fallback: model output withheld`.
- Copy: per-package copy plus `Copy all upgrades`; plain-text upgrade lines per ecosystem.
- Scan states: fast match render, then explanation pass; `Matching done` and `Writing
  explanations` status region; stop control aborts the explanation pass; `aria-busy` and stale
  note while a scan runs; retry button on failure; error receives focus and scroll.
- Summary: one sentence naming the exploited package and the first upgrade, plus a detail line
  with package, advisory and fix counts; `No gate set` when the gate is off; gate copy plain.
- Ask box hidden until findings exist; limits footer takes `limits_notice` and says when
  explanations were truncated.
- A11y: placeholder contrast, visible heading focus, spaces in accessible labels, advisory
  links named per advisory, 44px controls, one severity treatment for moderate/medium, error
  focus on mobile, reduced-motion KEV fill.
- Polish: no stray rules, shorter rail lede, `Full explanation` label, favicon, `<noscript>`,
  SBOM moved below results, sample-data note.

`DESIGN.md`
- Package layer, fix stamp, copy action, scan phases, 160ms motion and 44px control floor.

`tests/test_api.py`
- Update dashboard token assertions to the new structure; add `explain: false` test.

## Verification

`pytest -q` green; live scan of `examples/requirements.vulnerable.txt` shows the package layer,
one authoritative FIX per record, and the explanation phases; `impeccable detect` re-run; browser
Lighthouse accessibility check; keyboard focus and narrow-width render inspected.

## Non-goals

No new API endpoints, no streaming progress, no redesign of the ledger world, no data-freshness
timestamp (the API does not expose it).
