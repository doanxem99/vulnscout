# Loop: phase7-composer
Goal: composer.lock scans match OSV Packagist advisories and emit pkg:composer purls through the existing gate/SBOM paths.
Check: `python -m pytest -q` exits 0; live sync+scan of a composer.lock prints Packagist findings; CycloneDX carries pkg:composer.
Non-goals: composer.json, new UI, other ecosystems.
Budget: 8 iterations / 120k tokens
Plan: docs/plans/2026-12-08-phase7-composer.md
Iteration: 2
Next action: review, PR, publish 0.7.0, then full audit round
Log:
- [0] preflight: plan approved; baseline 178 passed; branch feat/phase7-composer
- [1] act: Packagist naming, SemVer dispatch, composer parser, purls, fixtures, docs, 0.7.0 | observe: 184 passed; live sync 15 advisories, scan 14 findings, composer purls | check: green
Stop reason:
Degraded: none
Review: 2 findings, 1 P1 fixed (Composer short/four-part ranges, validated sections); 187 tests pass.
