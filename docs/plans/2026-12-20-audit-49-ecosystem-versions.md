# Issue #49: Valid Go and npm fix versions are rejected

**Goal:** Validate model-claimed fixed versions and downgrade advice with per-ecosystem version rules instead of Python PEP 440 `packaging.Version` rules.

## Files/Interfaces

- `src/vulnscout/llm/explain.py`: import `matching._compare`; `_check_fixed_version` compares claimed vs installed and claimed vs published minimum with `_compare(..., ecosystem)` (None -> not-valid message, <=0 -> not newer, <0 -> below published fix); `_validate` action candidate comparison uses `_compare` with the finding ecosystem.
- `tests/test_llm_explain.py`: tests for Go pseudo-version and npm prerelease accepted as equal/newer valid fixes, below-fix rejected with the right message, and existing PyPI downgrade behavior preserved.

## Test (red first)

`tests/test_llm_explain.py::test_fixed_version_check_uses_ecosystem_version_rules`: Go `0.0.0-20220314234659-1baeb1ce4c0b` and npm `3.0.0-next.5` claims return `None` for matching advisories; an older Go pseudo-version and a lower npm prerelease return "below the published fix"/"not newer"; an npm downgrade action is rejected.

## Verification

Targeted red then green; full `pytest -q`.
