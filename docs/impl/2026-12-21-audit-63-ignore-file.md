# Implementation: issue #63 ignore file

**Goal:** Add a documented-risk ignore file that suppresses matching findings, requires a reason, supports optional package scope and expiry, and reports ignored findings separately.

**Plan:** `docs/plans/2026-12-21-audit-63-ignore-file.md`

## Files

- Create `src/vulnscout/ignores.py`: ignore rule model, JSON parsing/validation, file loading, expiry/scope matching.
- Modify `src/vulnscout/pipeline.py`: partition findings, rank ignored findings separately, skip explanations for ignored findings, keep ignored packages out of `no_match`, expose `ignored_finding_dict`.
- Modify `src/vulnscout/cli.py`: `--ignore`, default `.vulnscout-ignore`, ignored output in human/JSON, `IgnoreError` exit 2.
- Modify `README.md` and `docs/ci.md`: document format and gate behavior.
- Tests: `tests/test_ignores.py`, `tests/test_pipeline.py`, `tests/test_cli.py`.

## Interfaces

- `IgnoreError(ValueError)`
- `IgnoreRule(advisory_id: str, reason: str, package: str | None = None, expires: date | None = None)`
- `IgnoredFinding(finding: Finding, rule: IgnoreRule)`
- `parse_ignore_text(content: str, source: str = ".vulnscout-ignore") -> list[IgnoreRule]`
- `load_ignore_file(path: Path) -> list[IgnoreRule]`
- `apply_ignores(findings: list[Finding], rules: list[IgnoreRule], *, today: date | None = None) -> tuple[list[Finding], list[IgnoredFinding]]`
- `ScanResult.ignored_findings: list[IgnoredFinding]`
- `scan_packages(..., ignore_rules: list[IgnoreRule] | None = None, today: date | None = None) -> ScanResult`
- `ignored_finding_dict(ignored: IgnoredFinding) -> dict`

## Tasks

- [x] Add failing tests for ignore parsing/validation, pipeline separation, and CLI/gate behavior; observed missing module, missing `--ignore`, and active gate failures.
- [x] Implement `ignores.py` and pipeline integration; targeted tests green.
- [x] Wire CLI and docs; targeted and full tests, ruff check, production-file format check.
- [x] Record verification output and complete review.

## Verification output

- Targeted: `.venv/bin/python -m pytest tests/test_ignores.py tests/test_pipeline.py tests/test_cli.py -q` -> 50 passed.
- Full: `.venv/bin/python -m pytest` -> **267 passed, 1 pre-existing Starlette deprecation warning**.
- Lint: `.venv/bin/python -m ruff check src tests` -> `All checks passed!`.
- Format: `.venv/bin/python -m ruff format --check src/vulnscout/ignores.py` -> `1 file already formatted`. `cli.py` and `pipeline.py` still have pre-existing unformatted lines; new lines were manually formatted.
- Behavior verified: active ignore rules suppress matching findings from gate/explanations; expired rules leave findings active; ignored packages are not reported as `no_match`; CLI default `.vulnscout-ignore` and `--ignore` both load.

## Accepted risks

- `shortcut: ignore matching uses exact advisory ID and exact package name; alias matching and ecosystem scoping can be added later if needed.`
- `shortcut: CLI only; API/dashboard ignore input can reuse parse_ignore_text later.`
- `shortcut: expiry uses the machine's local calendar date; no timezone field.`
