# Phase 3 plan: CI gate and SBOM export

Date: 2026-12-01
Status: awaiting approval

## Goal

VulnScout can fail a pipeline on a severity threshold and export the scanned
inventory as an SBOM, so it runs on every push instead of once before a demo.

## Decisions

- Gate flag: `--fail-on {kev,critical,high,medium,any}`. Default is no gate.
- Exit codes become: `0` clean or below threshold, `1` gate tripped by findings,
  `2` usage, configuration, source or network error. This is a breaking change from
  "every error is 1"; the README and tests move with it.
- SBOM: CycloneDX 1.5 JSON plus SPDX 2.3 tag-value, both optional flags. Components come
  from the scanned packages; vulnerabilities come from the matched findings.
- The GitHub integration is a reusable workflow, not a JavaScript action: no build step,
  no store publishing, and it works from the repo URL today.
- SBOM and gate apply to `scan` only. `ask`, `bench`, `sync`, `serve` keep their behaviour.

## Files

Create:
- `src/vulnscout/sbom.py`
- `tests/test_sbom.py`
- `tests/test_gate.py`
- `.github/workflows/vulnscout-reusable.yml`
- `docs/ci.md`

Modify:
- `src/vulnscout/cli.py`
- `src/vulnscout/pipeline.py` (expose gate decision helper)
- `README.md`
- `pyproject.toml` / `__init__.py` (0.3.0)

## Interfaces

```python
# pipeline.py
GATE_LEVELS = ("kev", "critical", "high", "medium", "any")
def gate_failures(findings: list[Finding], level: str) -> list[Finding]: ...

# sbom.py
def cyclonedx_json(result, tool_version: str) -> dict: ...
def spdx_text(result, tool_version: str) -> str: ...
```

- `vulnscout scan ... --fail-on critical --sbom bom.json --spdx bom.spdx`
- Exit `1` when `gate_failures` is non-empty, and print a one-line gate summary to stderr.
- CycloneDX: `bomFormat: CycloneDX`, `specVersion: 1.5`, one component per package with
  `pkg:pypi/<name>@<version>` purl, plus `vulnerabilities` entries with id, source URL,
  ratings (severity from CVSS), and `affects` pointing at the component.
- SPDX: document header, `PackageName`/`PackageVersion`/`SPDXID` per package,
  `ExternalRef PACKAGE-MANAGER purl`, and a vulnerability comment per affected package.

## Tasks

1. Gate decision helper
   - `gate_failures` with severity ordering; kev matches only KEV findings; unknown level
     raises ValueError.
   - Test: unit cases per level including ties and empty findings.
   - Check: `pytest tests/test_gate.py -q`.

2. CLI flags and exit codes
   - `--fail-on`, `--sbom PATH`, `--spdx PATH` on `scan`; errors move to exit `2`; gate
     trip prints `Gate: N finding(s) at or above <level>` on stderr.
   - Test: scan with seeded store trips/does not trip; missing source and bad level exit `2`.
   - Check: `pytest tests/test_cli.py -q`.

3. CycloneDX export
   - Deterministic JSON, sorted components, purl encoding for names with dots/dashes,
     vulnerabilities linked by `affects.ref`.
   - Test: parse output, assert bomFormat/specVersion/component count/purl/vuln id/rating.
   - Check: `pytest tests/test_sbom.py -q -k cyclonedx`.

4. SPDX export
   - Tag-value text with document namespace, package blocks, purl external refs, and a
     vulnerability note listing advisory IDs per package.
   - Test: required headers, one `PackageName` per package, purl line, advisory id present.
   - Check: `pytest tests/test_sbom.py -q -k spdx`.

5. Reusable workflow and docs
   - `.github/workflows/vulnscout-reusable.yml` with `workflow_call` inputs
     `requirements-path` (default `requirements.txt`) and `fail-on` (default `high`),
     steps: setup Python, pip install from the repo, sync OSV + KEV, scan with SBOM,
     upload artifact, write job summary, comment on PR when the event is a pull request.
   - `docs/ci.md` shows a consumer workflow and the exit-code contract.
   - Test: files contain required keys and the scan step uses both `--fail-on` and `--sbom`.
   - Check: `pytest tests/test_packaging_docs.py -q`.

6. Verification
   - Full suite, then a manual run: sync into a temp DB, `scan --fail-on high --sbom` on
     the vulnerable example, assert exit `1` and valid JSON; `--fail-on kev` on the same
     file (KEV present) exits `1`; a clean pin exits `0` with an empty component set.
   - Check: `pytest -q` green, plus the three CLI runs with their observed exit codes.

## Non-goals

- No SARIF and no GitHub code-scanning upload (OSV findings have no code location).
- No new ecosystem support.
- No dashboard changes.
- No PyPI publishing; the workflow installs from the repository URL.

## Limits to document

- A gate needs a synced database; CI runs `sync` first, which needs network access.
- SBOM vulnerabilities reflect the OSV snapshot at sync time, not live data.
