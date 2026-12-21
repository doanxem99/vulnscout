# Implementation: SBOM resolved_from labels and requirements range regression

**Goal:** Preserve `resolved_from` on every SBOM package and lock in the already-fixed requirements range resolution with an exact regression test.

**Plan:** `docs/plans/2026-12-21-audit-sbom-resolved-from.md`

## Files

- `src/vulnscout/sbom.py`: add component-level `vulnscout:resolved_from` properties and SPDX `PackageComment` version-source text.
- `tests/test_sbom.py`: regression tests for CycloneDX components and SPDX package comments.
- `tests/test_sources.py`: exact regression test for `urllib3>=1.26` resolved to installed `2.2.0`.

## Interfaces

- `cyclonedx_json(result: ScanResult, tool_version: str) -> dict`
  - Each component includes `properties: [{"name": "vulnscout:resolved_from", "value": package.resolved_from}]` when `package.resolved_from` is set.
  - Components without `resolved_from` omit `properties`.
  - Existing vulnerability properties remain unchanged.
- `spdx_text(result: ScanResult, tool_version: str) -> str`
  - One `PackageComment` per package when it has findings, `resolved_from`, or both.
  - Parts are joined with `; `: `Known vulnerabilities: ...` and `Version source: <resolved_from>`.
  - No `PackageComment` when neither exists.

## Tasks

- [x] Add failing SBOM tests and the requirements regression test; targeted pytest showed 4 SBOM failures and the requirements test passing.
- [x] Implement SBOM labels; targeted tests passed 16/16.
- [x] Run full pytest, ruff check, and ruff format check; record output.

## Verification output

- Targeted: `.venv/bin/python -m pytest tests/test_sbom.py tests/test_sources.py::test_requirements_range_uses_installed_version_above_lower_bound -q` -> 16 passed.
- Full: `.venv/bin/python -m pytest` -> **248 passed, 1 warning** (pre-existing Starlette deprecation warning).
- Lint: `.venv/bin/python -m ruff check src tests` -> `All checks passed!`.
- Format: `.venv/bin/python -m ruff format --check src/vulnscout/sbom.py` -> `1 file already formatted`. Repo-wide format check still reports pre-existing unformatted files; new lines were manually formatted to match.
- Requirements repro: `load_dependencies_text("urllib3>=1.26\n", resolver=2.2.0)` -> `urllib3 2.2.0` with `resolved_from="installed environment"`.

## Accepted risks

- `shortcut: SPDX combines vulnerability and version-source text in one PackageComment; consumers must treat it as free text.`
- Finding 1 is already fixed on `main` by commit `1543c71`; only a regression test is added.
