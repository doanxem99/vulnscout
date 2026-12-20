# Implementation: issue #50 — unknown severity trips gate

Plan: `docs/plans/2026-12-20-audit-50-unknown-gate.md`.

- [x] Added/updated gate/CLI/API tests; red observed unknown ignored and missing counts.
- [x] Included unknown severity for medium/high/critical gate selection; CLI appends `(N unknown severity)`; API gate adds `unknown` count.
- [x] Targeted + full `pytest -q` green (1 existing Starlette warning).
- [ ] Commit, review, PR.
