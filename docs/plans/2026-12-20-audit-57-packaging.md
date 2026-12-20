# Issue #57: Tracked build output and broken dev extra

**Goal:** Untrack the 6 generated `src/vulnscout.egg-info` files (already ignored by `.gitignore`) and add Playwright to the `dev` extra so `pip install -e ".[dev]"` can collect browser tests.

## Files/Interfaces

- `git rm -r --cached src/vulnscout.egg-info` (working-tree files remain ignored).
- `pyproject.toml`: `dev = ["pytest>=8.0", "setuptools>=77", "playwright==1.66.1"]`.
- `tests/test_packaging_docs.py`: parse `pyproject.toml` and assert `playwright` is in dev extra.
- `README.md`: Development section already lists `python -m playwright install chromium`.

## Test (red first)

`tests/test_packaging_docs.py::test_dev_extra_includes_browser_test_dependency`: tomllib parse fails `"playwright"` absent until pyproject updated.

## Verification

Targeted red then green; `git ls-files src/vulnscout.egg-info` empty; `pytest -q`.
