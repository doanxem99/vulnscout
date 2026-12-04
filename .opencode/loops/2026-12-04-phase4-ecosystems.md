# Loop: phase4-ecosystems
Goal: VulnScout scans npm package-lock.json and Go go.sum, matches those versions against OSV npm and Go advisories, and reports them through the same ranking, explanations, gate and SBOM paths as Python.
Check: `python -m pytest -q` exits 0 with every test passing; a live `sync` + `scan` of the npm and Go fixtures prints findings with the correct ecosystem; SBOM purls switch to pkg:npm and pkg:golang.
Non-goals: pnpm, yarn, Cargo, Ruby, composer, go.mod without go.sum, installed node_modules, dashboard input formats, new LLM providers.
Budget: 8 iterations / 120k tokens
Plan: docs/plans/2026-12-04-phase4-ecosystems.md
Iteration: 6
Next action: independent review, fix must-fix, PR and tag
Log:
- [0] preflight: scope approved; baseline 140 passed; branch feat/phase4-ecosystems
- [1] act: Package.ecosystem, normalize_name, SemVer comparator, ecosystem dedupe | observe: tests/test_matching.py 10 passed | check: green
- [2] act: three-column package_index with legacy migration, per-ecosystem parse/query, sync body ecosystem | observe: tests/test_osv_store.py 13 passed; legacy copy migrated | check: green
- [3] act: npm package-lock v1/v3 parser with scoped names and skipped entries | observe: tests/test_sources.py 22 passed | check: green
- [4] act: go.sum parser, /go.mod dedupe, case-preserving names, pseudo-versions | observe: included in the 22 | check: green
- [5] act: pkg:npm and pkg:golang purls with ecosystem keys | observe: tests/test_sbom.py 8 passed | check: green
- [6] act: neutral prompts, pipeline/API/CLI ecosystem fields, README, 0.4.0 | observe: full suite 153 passed; live npm 4 findings, Go 27 findings, purls correct | check: green
- [7] act: review fixes (go.sum /go.mod retention, strict SemVer, invalid-version guard, unbounded npm v1 walk, purl + encoding and lowercased Go paths, bench ecosystem, non-object entries) | observe: 154 passed; live scans unchanged | check: green
Stop reason: build loop complete; review folded
Degraded: none
Finish: branch `feat/phase4-ecosystems` -> PR #4 (checks green) -> squash-merged; tag `v0.4.0` pushed; main and tag CI green. Main verification: 154 passed; live npm scan 4 findings, Go scan 27 findings; purls `pkg:npm/...` and `pkg:golang/...`; legacy DB migrated to the three-column index.
