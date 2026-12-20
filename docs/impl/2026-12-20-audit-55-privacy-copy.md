# Implementation: issue #55 — privacy copy

Plan: `docs/plans/2026-12-20-audit-55-privacy-copy.md`.

- [x] Added API notice and dashboard `#rail-status` copy tests; updated UI test target after first run showed status is on `#rail-status`.
- [x] Updated README privacy table/paragraph, API/CLI notices, and both dashboard local status strings to distinguish model calls from OSV sync.
- [x] Targeted API/UI tests and full `pytest -q` green.
- [x] Review round 1 found P1: online model prompts include package names/versions (prompts.py), so "only question and matched advisories" was wrong; P2 dashboard online branch/README table. Fixed all copy locations (API/CLI/README/dashboard online branches) to name question + package names/versions + matched advisories, and README table split into model-call vs sync rows; added API online notice test red->green; full suite green.
- [ ] Commit, re-review, PR.
