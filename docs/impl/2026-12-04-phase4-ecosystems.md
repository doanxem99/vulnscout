# Implementation: phase 4 multi-ecosystem

Plan: `docs/plans/2026-12-04-phase4-ecosystems.md`
Goal: VulnScout scans npm `package-lock.json` and Go `go.sum`, matches OSV npm and Go advisories, and carries them through ranking, explanations, gate and SBOM.

## Files

- `models.py`: `Package.ecosystem`, `Advisory.package_ecosystem`, `normalize_name`.
- `matching.py`: SemVer parse/compare, ecosystem dispatch, ecosystem-aware dedupe.
- `osv_store.py`: three-column `package_index` + migration, per-ecosystem queries and advisory parsing.
- `sources.py`: `_load_package_lock`, `_load_go_sum`, ecosystem-aware dedupe.
- `sbom.py`: `pkg:npm` and `pkg:golang` purls, ecosystem keys.
- `pipeline.py`, `api.py`, `cli.py`, `llm/prompts.py`: ecosystem field, neutral wording, help text.
- Tests and fixtures: `tests/fixtures/sources/{package-lock.v3.json,package-lock.v1.json,go.sum,osv_npm_go.json}`, `tests/test_{matching,osv_store,sources,sbom,cli}.py`.
- Version `0.4.0`.

## Tasks

- [x] Ecosystem model, normalization, SemVer comparator (`pytest tests/test_matching.py -q`) — 10 passed.
- [x] Store migration and per-ecosystem index (`pytest tests/test_osv_store.py -q`) — 13 passed.
- [x] npm lockfile parser v1/v3 (`pytest tests/test_sources.py -q -k package_lock`) — passed.
- [x] Go go.sum parser (`pytest tests/test_sources.py -q -k go_sum`) — passed.
- [x] SBOM purls (`pytest tests/test_sbom.py -q`) — 8 passed.
- [x] Prompts, pipeline, CLI, README, version (`pytest -q`) — 153 passed; live smoke below.

## Live verification

- `sync` npm fixture: 4 advisories for 3 packages; scan: 4 lodash findings.
- `sync` go.sum: 46 advisories for 3 modules; scan: 27 Go findings including a critical x/crypto advisory.
- `Not checked` printed for the linked npm workspace and the non-SemVer go.sum line.
- CycloneDX purls: `pkg:npm/%40types/node@20.11.0`, `pkg:npm/left-pad@1.3.0`, `pkg:npm/lodash@4.17.20`.
- Legacy DB copy migrated to columns `ecosystem, package_name, advisory_id` with existing rows under `PyPI`.

## Accepted risks and shortcuts

- `shortcut:` npm resolution relies on `package-lock.json` v1/v2/v3 only; `package.json`, yarn and pnpm stay unsupported this phase.
- `shortcut:` Go `go.sum` is a checksum list, so modules that appear only in `go.mod` (replace directives) are not covered; `go.sum` lines are used as the version source.
- `shortcut:` SemVer strictness rejects npm tags such as `file:` and Go pseudo-tags it cannot parse; those surface as `Not checked`.
- API and dashboard remain Python-text-only; npm/Go are CLI/workflow inputs.
- The reusable workflow has still not executed in Actions; only parsed and asserted.

## Deviations

- Fixtures use lodash `4.17.20` and `golang.org/x/text v0.3.6` captured from OSV, rather than the plan's illustrative `4.17.15`/`v0.3.7`.
- Review round (kimi-k3.1-pro, 10 findings, 0 P0, 1 P1): `/go.mod`-only go.sum lines now keep their module version instead of being dropped; invalid installed versions no longer match open-ended ranges; SemVer rejects empty and leading-zero identifiers; npm v1 traversal is unbounded and reports non-object entries; purls percent-encode `+` and lowercase Go paths; benchmark patched cases inherit the ecosystem. 154 tests pass.
