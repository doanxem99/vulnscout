# Implementation: issue #57 — packaging cleanup

Plan: `docs/plans/2026-12-20-audit-57-packaging.md`.

- [x] Added failing dev-extra test; red observed playwright missing.
- [x] Added `playwright==1.66.1` to dev extra; untracked 6 egg-info files via `git rm -r --cached`; `git ls-files src/vulnscout.egg-info` returns 0.
- [x] Targeted + full `pytest -q` green.
- [ ] Commit, review, PR.
