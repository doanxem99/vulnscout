# Issue #60: CI gaps

**Goal:** Add ruff lint to CI, run tests on Python 3.12-3.14 matrix, pass `--no-llm` and cache the SQLite DB in the reusable gate workflow.

## Files/Interfaces

- `requirements.txt`: add `ruff==0.17.8`.
- `.github/workflows/ci.yml`: matrix `python-version: ["3.12", "3.13", "3.14"]` (`fail-fast: false`), lint step `python -m ruff check src tests`.
- `.github/workflows/vulnscout-reusable.yml`: cache `data/vulnscout.db*` with `actions/cache@v4`, add `--no-llm` to scan command.
- `tests/test_packaging_docs.py`: assert new workflow tokens/lock pin; docs remain consistent.
- Ruff findings fixed if any.

## Verification

Packaging tests red->green; `python -m ruff check src tests`; full pytest; CI matrix passes on PR.
