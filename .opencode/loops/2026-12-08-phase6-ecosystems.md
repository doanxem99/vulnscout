# Loop: phase6-ecosystems
Goal: VulnScout scans yarn v1/Berry, pnpm, Cargo.lock and Gemfile.lock, matching npm, crates.io and RubyGems advisories and exporting cargo/gem purls.
Check: `python -m pytest -q` exits 0; live sync+scan of each new fixture prints findings with the right ecosystem; CycloneDX carries pkg:cargo and pkg:gem purls.
Non-goals: Composer, lockfile solving, dashboard redesign, PyPI publishing.
Budget: 8 iterations / 120k tokens
Plan: docs/plans/2026-12-08-phase6-ecosystems.md
Iteration: 5
Next action: independent review, fix must-fix, PR, tag 0.6.0
Log:
- [0] preflight: plan approved; baseline 165 passed; branch feat/phase6-ecosystems
- [1] act: crates.io SemVer and RubyGems comparator | observe: 11 passed (later 12) | check: green
- [2] act: yarn v1/Berry and pnpm parsers + fixtures | observe: test_sources 27 passed | check: green
- [3] act: Cargo.lock and Gemfile.lock parsers | observe: 30 passed | check: green
- [4] act: store/matching/SBOM integration with osv_extra | observe: 22 passed | check: green
- [5] act: CLI/API/docs/picker/limits/0.6.0 | observe: 177 passed; live yarn 5, pnpm 5, Cargo 2, Gemfile 62; cargo purls correct | check: green
Stop reason:
Degraded: none
Review: 10 findings, 0 P0, 6 P1 fixed (Ruby padding/hyphen, gem names/platforms, pnpm v6 keys and peer hashes, full Ruby match, crates.io-only registry, Cargo build metadata, GIT/PATH gems). 178 tests pass.
Finish: branch -> PR #9 (checks green) -> merged; main CI green. Main verification: 178 passed; live yarn 5 findings, pnpm 5, Cargo 2, Gemfile 62; cargo purls correct. Tag and PyPI release deliberately not pushed until the PyPI trusted publisher exists, so the Release workflow is not left red.
