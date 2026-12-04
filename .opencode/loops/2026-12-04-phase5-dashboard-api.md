# Loop: phase5-dashboard-api
Goal: The API and dashboard accept npm package-lock.json and go.sum, expose the severity gate, and offer CycloneDX and SPDX downloads.
Check: `python -m pytest -q` exits 0; a live POST /scan with a package-lock filename returns npm findings plus gate state; POST /sbom returns valid CycloneDX; the dashboard detector reports no new findings.
Non-goals: new ecosystems, server-side uploads, auth, streaming, manifest parsing beyond current formats.
Budget: 8 iterations / 120k tokens
Plan: docs/plans/2026-12-04-phase5-dashboard-api.md
Iteration: 5
Next action: commit, PR, merge, tag 0.5.0
Log:
- [0] preflight: plan approved; baseline 155 passed; branch feat/phase5-dashboard-api
- [1] act: text loaders sharing npm/go parsers | observe: test_sources 24 passed | check: green
- [2] act: API filename/fail_on/not_checked/gate, SourceError 400, ask filename | observe: test_api 15 passed | check: green
- [3] act: POST /sbom CycloneDX and SPDX | observe: sbom API tests passed | check: green
- [4] act: dashboard file picker, gate selector/status, SBOM downloads, ecosystem stamps, not-checked note | observe: static assertions pass, Node parses JS, 162 passed | check: green
- [5] act: live browser run on package-lock, gate high; detector | observe: 5 records, gate fails 2, npm stamp, CycloneDX download 3824 bytes via /sbom 200; detector only pinned palette | check: green
Stop reason:
Degraded: none
Review: 8 findings, 0 P0, 1 P1 fixed (Ask filename) plus P2s (success-only scanned inputs, picker extensions, stale file read); 165 tests pass.
Finish: branch -> PR #6 (checks green) -> merged; tag `v0.5.0`; main and tag CI green, including the Gate self-test on the tag. Main verification: 165 passed; live dashboard run uploaded a package-lock, high gate failed with 2 findings, npm stamp and Not checked note shown, CycloneDX downloaded through POST /sbom (200, 68 ms).
