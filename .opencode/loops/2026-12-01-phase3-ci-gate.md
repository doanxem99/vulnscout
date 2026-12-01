# Loop: phase3-ci-gate
Goal: `vulnscout scan` fails a pipeline on a severity threshold and exports CycloneDX or SPDX for the scanned packages and findings.
Check: `python -m pytest -q` exits 0 with every test passing; `scan --fail-on high --sbom` on the vulnerable example exits 1 and writes valid JSON; `scan --fail-on kev` exits 1; a clean pin exits 0.
Non-goals: SARIF or code-scanning upload, new ecosystems, dashboard changes, PyPI publishing.
Budget: 8 iterations / 120k tokens
Plan: docs/plans/2026-12-01-phase3-ci-gate.md
Impl doc: docs/impl/2026-12-01-phase3-ci-gate.md
Iteration: 6
Next action: independent review, fix must-fix, then PR
Log:
- [0] preflight: plan approved; implementation doc written; baseline 120 passed on main
- [1] act: gate_failures + GATE_LEVELS with severity ranks | observe: 5 passed | check: green
- [2] act: sbom.py CycloneDX 1.5 + SPDX 2.3 | observe: 5 passed | check: green
- [3] act: scan --fail-on/--sbom/--spdx, gate summary on stderr, errors now exit 2, CLI tests | observe: 26 passed in gate+cli | check: green
- [4] act: reusable workflow, docs/ci.md, packaging assertions, version 0.3.0 | observe: 134 passed | check: green
- [5] act: manual exit-code matrix and SBOM inspection | observe: high=1, clean=0, requests_kev=0, example_kev=1; CycloneDX 5 components/28 vulns; SPDX 5 packages | check: green
- [6] act: review (kimi-k3.1-pro): 10 findings, 0 P0, 2 P1. Fixed P1s (gate survives closed pipe; workflow inputs via env, no shell injection) and P2s (config/sqlite/SBOM-write errors exit 2, purl encoding, CVSS method omitted, unique SPDX namespaces and IDs, non-blocking PR comment) | observe: 140 passed; YAML parses; gate matrix unchanged | check: green
Stop reason: build loop complete; review folded
Degraded: none
Finish: branch `feat/phase3-ci-gate` -> PR #3 (checks green) -> squash-merged; tag `v0.3.0` pushed; main and tag CI green. Main verification: 140 passed; gate matrix high=1, clean=0, requests_kev=0, example_kev=1; CycloneDX 1.5 5 components/28 vulns; SPDX 2.3 5 packages. Risk: the reusable workflow itself has not run in Actions; only parsed and asserted.
