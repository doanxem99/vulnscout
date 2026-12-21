# Issue #65: only-new-findings baseline mode

**Goal:** Let a PR scan compare against a baseline JSON report, fail the gate only on newly introduced findings, and report existing debt separately.

## Files and interfaces

- Create `src/vulnscout/baseline.py`
  - `BaselineError(ValueError)`
  - `finding_key(finding: Finding) -> tuple[str, str, str, str]` using `(ecosystem, package, version, advisory_id)`.
  - `parse_baseline_text(content: str, source: str = "baseline.json") -> set[tuple[str, str, str, str]]`
  - `load_baseline_file(path: Path) -> set[tuple[str, str, str, str]]`
  - `partition_findings(findings: list[Finding], baseline: set[tuple[str, str, str, str]]) -> tuple[list[Finding], list[Finding]]` returning `(new, existing)` in original order.
  - Baseline input is the JSON emitted by `vulnscout scan --json`; require an object with a `findings` list and each finding's `package`, `version`, `ecosystem`, `advisory.id`.
- Modify `src/vulnscout/cli.py`
  - Add `scan --baseline <path>`.
  - Without baseline: behavior unchanged.
  - With baseline: gate evaluates only new findings; `not_checked` still fails the gate; existing findings print under `Existing findings (baseline)`; JSON adds `new_findings` and `existing_findings`.
  - `BaselineError` exits 2 with `Baseline error: ...`.
- Modify `README.md` and `docs/ci.md`: document baseline workflow.
- Tests:
  - Create `tests/test_baseline.py`: parsing/validation, missing file, key includes version/advisory, partition order.
  - Modify `tests/test_cli.py`: baseline generated from JSON; new finding fails gate; existing debt passes gate and prints separately; malformed/missing baseline exits 2.

## Verification

- `.venv/bin/python -m pytest tests/test_baseline.py tests/test_cli.py -q` -> pass
- `.venv/bin/python -m pytest` -> pass
- `.venv/bin/python -m ruff check src tests` -> pass
- `.venv/bin/python -m ruff format --check src/vulnscout/baseline.py` -> formatted

## Accepted risks

- `shortcut: baseline identity is exact (ecosystem, package, version, advisory ID); a version bump makes a finding new even when the advisory is the same.`
- `shortcut: baseline file must come from vulnscout scan --json; other report formats are rejected.`
- `shortcut: CLI only; API baseline input can reuse the same helper later.`
