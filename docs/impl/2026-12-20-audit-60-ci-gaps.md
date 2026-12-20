# Implementation: issue #60 — CI gaps

Plan: `docs/plans/2026-12-20-audit-60-ci-gaps.md`.

- [x] Added failing packaging token tests; red observed missing tokens.
- [x] Pinned `ruff==0.17.8`, added `[tool.ruff]` core rules (`E4,E7,E9,F`, line-length 100), CI lint step, Python 3.12-3.14 matrix, reusable `--no-llm` + `actions/cache@v4` DB cache.
- [x] `python -m ruff check src tests` auto-removed 8 unused imports and now passes cleanly; full `pytest -q` green.
- [ ] Commit, review, PR.
