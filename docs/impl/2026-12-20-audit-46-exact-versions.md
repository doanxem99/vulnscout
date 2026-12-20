# Implementation: issue #46 — exact-version advisories

Plan: `docs/plans/2026-12-20-audit-46-exact-versions.md`.

- [x] Added failing matching test; red observed `[] != ["AUDIT-EXACT-1"]`.
- [x] Added `affected_versions` to `Advisory`, collected exact versions in `advisory_from_osv`, kept advisories with ranges or versions, exact-version fallback in `match_packages`.
- [x] Targeted test green; full `pytest -q` green (1 existing Starlette warning).
- [ ] Commit, review, PR.
