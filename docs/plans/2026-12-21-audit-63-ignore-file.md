# Issue #63: ignore file with advisory ID, reason, expiry and package scope

**Goal:** Let teams accept documented risk without disabling the CI gate. A project ignore file suppresses matching findings, requires a reason, supports optional package scope and expiry date, and reports ignored findings separately.

## Format

Default file: `.vulnscout-ignore` in the current working directory. Override with `scan --ignore <path>`. JSON object:

```json
{
  "ignores": [
    {
      "advisory": "GHSA-j8r2-6x86-q33q",
      "package": "requests",
      "reason": "Accepted risk: proxy not used in production",
      "expires": "2027-01-31"
    }
  ]
}
```

- `advisory` and `reason` are required non-empty strings.
- `package` is optional; exact match against the package name in the scan.
- `expires` is optional `YYYY-MM-DD`; the rule applies while `expires >= today` and expires automatically after that date.
- Unknown fields, malformed JSON, invalid dates and missing required fields are errors (CLI exit 2).

## Files and interfaces

- Create `src/vulnscout/ignores.py`
  - `IgnoreError(ValueError)`
  - `IgnoreRule(advisory_id: str, reason: str, package: str | None = None, expires: date | None = None)`
  - `IgnoredFinding(finding: Finding, rule: IgnoreRule)`
  - `parse_ignore_text(content: str, source: str = ".vulnscout-ignore") -> list[IgnoreRule]`
  - `load_ignore_file(path: Path) -> list[IgnoreRule]`
  - `apply_ignores(findings: list[Finding], rules: list[IgnoreRule], *, today: date | None = None) -> tuple[list[Finding], list[IgnoredFinding]]`
- Modify `src/vulnscout/pipeline.py`
  - `ScanResult.ignored_findings: list[IgnoredFinding] = field(default_factory=list)`
  - `scan_packages(..., ignore_rules: list[IgnoreRule] | None = None, today: date | None = None) -> ScanResult`
  - active findings are ranked and explained; ignored findings are ranked separately, not explained, excluded from gate failures, and still count as matched packages for `no_match`.
  - `ignored_finding_dict(ignored: IgnoredFinding) -> dict` adds `ignore: {reason, package, expires}` to `finding_dict`.
- Modify `src/vulnscout/cli.py`
  - `scan --ignore <path>` option; auto-load `.vulnscout-ignore` when present.
  - human output prints an `Ignored findings` section with reason/expiry; JSON adds `ignored_findings`.
  - catch `IgnoreError` and exit 2 with `Ignore error: ...`.
- Modify `README.md` and `docs/ci.md` with the ignore file format and gate behavior.
- Tests:
  - Create `tests/test_ignores.py`: parsing/validation, expiry, package scope, missing/malformed file.
  - Modify `tests/test_pipeline.py`: ignored findings separated, not explained, excluded from gate, package not misreported as `no_match`.
  - Modify `tests/test_cli.py`: `--ignore` and default `.vulnscout-ignore`, JSON/human output, gate passes when failing finding is ignored, expired rule keeps finding active, malformed file exits 2.

## TDD and verification

1. Write failing tests first; run `.venv/bin/python -m pytest tests/test_ignores.py tests/test_pipeline.py tests/test_cli.py -q` and confirm failures are due to missing ignore support.
2. Implement `ignores.py`, pipeline integration, CLI and docs.
3. Run targeted tests green, then:
   - `.venv/bin/python -m pytest` -> all pass
   - `.venv/bin/python -m ruff check src tests` -> no errors
   - `.venv/bin/python -m ruff format --check src/vulnscout/ignores.py src/vulnscout/pipeline.py src/vulnscout/cli.py` -> changed production files formatted (repo-wide format check has pre-existing issues).
4. Commit on a `feat/` branch, cross-model review, PR, green CI, merge.

## Accepted risks

- `shortcut: ignore matching uses exact advisory ID and exact package name; alias matching and ecosystem scoping can be added later if needed.`
- `shortcut: CLI only; API/dashboard ignore input can reuse parse_ignore_text later.`
- `shortcut: expiry uses the machine's local calendar date; no timezone field.`
