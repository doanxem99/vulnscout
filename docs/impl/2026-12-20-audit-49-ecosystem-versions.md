# Implementation: issue #49 — ecosystem-aware explanation versions

Plan: `docs/plans/2026-12-20-audit-49-ecosystem-versions.md`.

- [x] Added failing Go/npm validation test; red observed "not a valid version" for valid Go/npm fixes.
- [x] Replaced PEP 440 checks in `_check_fixed_version` and `_validate` action comparison with ecosystem-aware `matching._compare`.
- [x] Targeted validation + downgrade tests green; full `pytest -q` green (1 existing Starlette warning).
- [ ] Commit, review, PR.
