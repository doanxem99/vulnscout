# Implementation: phase 3 CI gate and SBOM

Plan: `docs/plans/2026-12-01-phase3-ci-gate.md`
Goal: `vulnscout scan` can fail a pipeline on a severity threshold and export CycloneDX 1.5 JSON or SPDX 2.3 text for the scanned packages and findings.

## Files

- `src/vulnscout/pipeline.py`: add `GATE_LEVELS` and `gate_failures(findings, level)`.
- `src/vulnscout/sbom.py`: `cyclonedx_json(result, tool_version)` and `spdx_text(result, tool_version)`.
- `src/vulnscout/cli.py`: scan flags `--fail-on`, `--sbom`, `--spdx`; error exits become `2`.
- `.github/workflows/vulnscout-reusable.yml`: reusable scan workflow.
- `docs/ci.md`: consumer usage and exit-code contract.
- Tests: `tests/test_gate.py`, `tests/test_sbom.py`, CLI additions in `tests/test_cli.py`, workflow assertions in `tests/test_packaging_docs.py`.
- Version `0.3.0`.

## Interfaces

```python
GATE_LEVELS = ("kev", "critical", "high", "medium", "any")
def gate_failures(findings: list[Finding], level: str) -> list[Finding]
def cyclonedx_json(result: ScanResult, tool_version: str) -> dict
def spdx_text(result: ScanResult, tool_version: str) -> str
```

Exit codes: `0` pass, `1` gate tripped, `2` usage/config/source/network error.

## Tasks

- [x] Gate helper + tests (`pytest tests/test_gate.py -q`) — 5 passed.
- [x] CLI flags, SBOM writing, exit-code change + tests (`pytest tests/test_cli.py -q`) — 26 passed with gate tests.
- [x] CycloneDX export + tests (`pytest tests/test_sbom.py -q -k cyclonedx`) — 3 passed.
- [x] SPDX export + tests (`pytest tests/test_sbom.py -q -k spdx`) — 2 passed.
- [x] Reusable workflow + docs + file assertions (`pytest tests/test_packaging_docs.py -q`) — passed.
- [x] Full run and manual exit-code checks (`pytest -q`; three CLI runs) — 134 passed; high=1, clean=0, requests_kev=0, example_kev=1; CycloneDX 1.5 with 5 components and 28 vulnerabilities; SPDX 2.3 with 5 packages.

## Accepted risks and shortcuts

- `shortcut:` Gate compares the qualitative severity label (CVSS band), not a user-set per-CVE score; upgrade when policy needs per-advisory overrides.
- `shortcut:` SPDX `Created:` timestamp uses the run time, so the file is not byte-reproducible; supply a fixed value only if reproducible SBOM diffs are required.
- `shortcut:` The reusable workflow installs VulnScout from a configurable git source defaulting to `doanxem99/vulnscout@main`; publishing to PyPI removes that override.
- No SARIF: OSV findings carry no code location.

## Deviations

- Review round: gate status survives a closed stdout (`args.gate_status`), workflow passes all inputs through environment variables, fork-PR comments are non-blocking, configuration and SQLite failures map to exit `2`, SBOM write failures map to exit `2`, purls percent-encode reserved characters, the CVSS `method` field is omitted rather than claiming v3 for v3.1 vectors, SPDX namespaces include a UUID and SPDXIDs include a digest.
- 140 tests pass after the fixes.

## Final state

Shipped on `main` through PR #3; tag `v0.3.0`; `main` and tag CI both green. Manual matrix on a synced database: `--fail-on high` exits 1 with 12 findings, `--fail-on kev` exits 1 on the example and 0 on a requests-only pin, `--fail-on any` on a clean pin exits 0. SBOM output: CycloneDX 1.5, 5 components, 28 vulnerabilities; SPDX 2.3, 5 packages.

Deferred: the reusable workflow has never executed inside Actions (only parsed and asserted in tests); its first real call happens when a consumer references it. SARIF stays out of scope because OSV findings have no source location.
