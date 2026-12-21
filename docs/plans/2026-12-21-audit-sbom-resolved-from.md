# Audit gaps: requirements range resolution and SBOM resolved_from labels

**Goal:** Close the two audit gaps: keep requirements ranges resolved from the installed environment and make SBOM exports preserve `resolved_from` for every package.

## Diagnosis

1. **Requirements range resolution:** already fixed on `main` by commit `1543c71` (`fix: resolve requirements ranges from the installed environment (#71)`). Reproduction with `load_dependencies_text("urllib3>=1.26\n", resolver=lambda name: "2.2.0")` returns `urllib3 2.2.0` with `resolved_from == "installed environment"`. `_requirements_packages` in `src/vulnscout/sources.py` sends `>=` and `~=` specs through `_resolve`, and the old test asserting `1.26`/`None` was already updated to `1.26.4`/`INSTALLED_ENV`. Action: add an exact regression test for the reported `2.2.0` case; no production change needed.
2. **SBOM exports drop the label:** reproduced on `main`. `cyclonedx_json` only adds `vulnscout:resolved_from` to vulnerability entries, and `spdx_text` only emits `PackageComment` for packages with findings. Clean guessed packages lose the label.

## Files and interfaces

- `src/vulnscout/sbom.py`
  - `cyclonedx_json(result: ScanResult, tool_version: str) -> dict`: each component gets `properties: [{"name": "vulnscout:resolved_from", "value": package.resolved_from}]` when `package.resolved_from` is set; omit `properties` when unset. Keep existing vulnerability properties unchanged.
  - `spdx_text(result: ScanResult, tool_version: str) -> str`: emit one `PackageComment` per package when it has findings, `resolved_from`, or both. Combine parts with `; `:
    - `Known vulnerabilities: ...`
    - `Version source: <resolved_from>`
    Omit `PackageComment` when neither exists.
- `tests/test_sbom.py`
  - Update `test_spdx_records_vulnerabilities_per_package` for the extra resolved_from comment on `anyio`.
  - Add `test_cyclonedx_component_carries_resolved_from_property`: resolved package component has the property; pinned components do not.
  - Add `test_spdx_package_comment_includes_resolved_from`: resolved package gets `Version source: installed environment`; package with both finding and resolved_from gets one combined comment.
- `tests/test_sources.py`
  - Add `test_requirements_range_uses_installed_version_above_lower_bound`: `urllib3>=1.26` with resolver `2.2.0` returns `2.2.0` and `INSTALLED_ENV`.

## TDD and verification

1. Add the new tests first; run `.venv/bin/python -m pytest tests/test_sbom.py tests/test_sources.py -q` and confirm the SBOM tests fail while the requirements test passes (finding 1 already fixed).
2. Implement the SBOM changes.
3. Run targeted tests green, then:
   - `.venv/bin/python -m pytest -q` -> all tests pass
   - `.venv/bin/python -m ruff check src tests` -> no errors
   - `.venv/bin/python -m ruff format --check src tests` (if available) -> no changes
4. Commit on a `fix/` branch, cross-model review, PR, green CI, merge.

## Accepted risks

- `shortcut: SPDX combines vulnerability and version-source text in one PackageComment to avoid duplicate SPDX comment fields; parse consumers should treat it as free text.`
- Gap 1 is already fixed in current `main`; the new test only guards the reported scenario.
