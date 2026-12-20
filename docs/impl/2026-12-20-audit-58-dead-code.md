# Implementation: issue #58 — dead code cleanup

Plan: `docs/plans/2026-12-20-audit-58-dead-code.md`.

- [x] Removed `explain_findings`, `app.state.cache` assignment, bench `--json` flag, `OSVStore.is_in_kev`, `OSVStore.cache_set`, `pipeline.scan_text`, `pipeline.ask_text`; updated pipeline/store tests to live APIs.
- [x] `rg` shows no references; full `pytest -q` green (1 existing Starlette warning).
- [x] Review found 3 imports left dead by wrapper removal in `pipeline.py` (`Path`, `Callable`, `parse_requirements_text`); removed as completion of deletion task; reran tests.
- [ ] Commit, PR.
