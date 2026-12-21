# Implementation: issue #65 only-new-findings baseline mode

**Goal:** Add `scan --baseline <json>` so the gate fails only on findings not present in a previous `scan --json` report, while existing debt is reported separately.

**Plan:** `docs/plans/2026-12-21-audit-65-only-new-findings.md`

## Files

- Create `src/vulnscout/baseline.py`: baseline parser/loader, finding key, partition helper.
- Modify `src/vulnscout/cli.py`: `--baseline`, gate on new findings, separate existing debt output, JSON fields, error exit 2.
- Modify `README.md`, `docs/ci.md`.
- Create `tests/test_baseline.py`; modify `tests/test_cli.py`.

## Interfaces

- `finding_key(finding: Finding) -> tuple[str, str, str, str]`
- `parse_baseline_text(content: str, source: str = "baseline.json") -> set[tuple[str, str, str, str]]`
- `load_baseline_file(path: Path) -> set[tuple[str, str, str, str]]`
- `partition_findings(findings, baseline) -> tuple[list[Finding], list[Finding]]`

## Tasks

- [x] Write failing baseline and CLI tests; observed missing module and missing `--baseline` failures.
- [x] Implement baseline parser and CLI integration.
- [x] Run targeted/full tests, ruff check, format check; update docs.

## Verification output

- Targeted: `.venv/bin/python -m pytest tests/test_baseline.py tests/test_cli.py -q` -> 46 passed.
- Full: `.venv/bin/python -m pytest` -> **284 passed, 1 pre-existing Starlette warning**.
- Lint: `.venv/bin/python -m ruff check src tests` -> `All checks passed!`.
- Format: `.venv/bin/python -m ruff format --check src/vulnscout/baseline.py` -> `1 file already formatted`.

## Accepted risks

- `shortcut: baseline identity is exact (ecosystem, package, version, advisory ID); a version bump makes a finding new even when the advisory is the same.`
- `shortcut: baseline file must come from vulnscout scan --json; other report formats are rejected.`
- `shortcut: CLI only; API baseline input can reuse the same helper later.`
