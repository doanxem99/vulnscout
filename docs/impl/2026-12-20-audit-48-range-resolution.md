# Implementation: issue #48 — resolve requirements ranges like pyproject

Plan: `docs/plans/2026-12-20-audit-48-range-resolution.md`.

- [x] Added failing path/text range resolution test; red observed `3.2` instead of installed `4.2`.
- [x] Added `_requirements_packages` helper resolving `>=`/`~=` specs through `_resolve`; wired path and text requirements loaders.
- [x] Updated legacy expectations that ranges kept lower bound; targeted and full `pytest -q` green (1 existing Starlette warning).
- [ ] Commit, review, PR.
