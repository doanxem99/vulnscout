# Implementation: phase 6 more ecosystems

Plan: `docs/plans/2026-12-08-phase6-ecosystems.md`
Goal: yarn v1/Berry, pnpm, Cargo.lock and Gemfile.lock scan through the same pipeline.

## Changes

- `matching.py`: crates.io uses SemVer; RubyGems comparator (numeric and alphabetic segments,
  prerelease before release, first token must be numeric).
- `sources.py`: `_yarn_parts`, `_pnpm_parts`, `_cargo_parts`, `_gemfile_parts` plus path and
  text loaders; registry entries for `yarn*.lock`, `pnpm-lock.yaml`, `Cargo.lock`,
  `Gemfile.lock`.
- `sbom.py`: `pkg:cargo` and `pkg:gem` purls.
- `pipeline.py` limits notice; CLI help; dashboard picker accepts `.lock`/`.yaml`; README;
  version `0.6.0`.
- Fixtures: yarn v1 and Berry locks, pnpm lock, Cargo.lock, Gemfile.lock, and a trimmed OSV
  fixture for `time` (crates.io) and `rack` (RubyGems).

## Tasks

- [x] Comparators (`pytest tests/test_matching.py -q`) — 11 passed, then 12 with the extra
  ecosystem match.
- [x] Yarn and pnpm parsers (`pytest tests/test_sources.py -q`) — 30 passed.
- [x] Cargo and Gemfile parsers — same run.
- [x] Store, matching, SBOM integration (`pytest tests/test_matching.py tests/test_sbom.py -q`)
  — 22 passed.
- [x] CLI, API, dashboard, docs, 0.6.0 (`pytest -q`) — 177 passed.
- [x] Live verification: yarn 5 findings, pnpm 5, Cargo 2, Gemfile 62; CycloneDX purls
  `pkg:cargo/regex@1.5.4` and `pkg:cargo/time@0.1.44`.

## Risks and shortcuts

- `shortcut:` Yarn and pnpm are parsed line-by-line, not with a YAML parser; unusual
  indentation or inline maps can land an entry in `Not checked`.
- `shortcut:` Gemfile platform suffixes are stripped only for known platform names.
- RubyGems comparison is a practical subset of Gem::Version, not a full port.
- No Composer support; PyPI publishing still waits on the account sign-in.
