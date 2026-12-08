# Plan: phase 6 more ecosystems

Date: 2026-12-08
Status: approved by the user ("start phase 6 first")

## Goal

Add yarn lockfiles (v1 and Berry), pnpm lockfiles, Cargo.lock and Gemfile.lock to the same
scan, rank, explain, gate and SBOM paths as Python, npm and Go.

## Decisions

- Ecosystems: `npm` (yarn v1 and Berry, pnpm), `crates.io` (Cargo.lock), `RubyGems`
  (Gemfile.lock). OSV ecosystem strings are exactly those.
- Version comparison: crates.io uses the existing SemVer comparator; RubyGems gets a
  dedicated comparator (numeric versus alphabetic segments, prerelease sorts before the
  release, no SemVer assumptions).
- Parsers are line-based where the file is not strict JSON/TOML; no new dependency. Yarn v1
  and Berry are distinguished by `__metadata:`.
- Unsupported entries (workspace/link entries, missing versions, unparseable keys) go into
  `Not checked`, never dropped.
- SBOM purls: `pkg:cargo/<name>` and `pkg:gem/<name>`.
- API and dashboard get the new filenames through the existing text loader; the dashboard
  picker accepts `.lock` and `.yaml` again, because those formats are now supported.

## Files

- `src/vulnscout/sources.py`: `_load_yarn_lock`, `_load_pnpm_lock`, `_load_cargo_lock`,
  `_load_gemfile_lock`, registry entries, text-loader branches.
- `src/vulnscout/matching.py`: `crates.io` and `RubyGems` dispatch, `_compare_rubygems`.
- `src/vulnscout/sbom.py`: cargo and gem purls.
- `src/vulnscout/pipeline.py`: limits notice lists all ecosystems.
- Tests and fixtures: `tests/fixtures/sources/{yarn.v1.lock,yarn.berry.lock,pnpm-lock.yaml,Cargo.lock,Gemfile.lock,osv_extra.json}`.
- `README.md`, `src/vulnscout/cli.py` help, version `0.6.0`.

## Interfaces

```python
_load_yarn_lock(path) -> (list[Package], list[str])
_load_pnpm_lock(path) -> (list[Package], list[str])
_load_cargo_lock(path) -> (list[Package], list[str])
_load_gemfile_lock(path) -> (list[Package], list[str])
is_version_affected(version, ranges, ecosystem="PyPI")
```

Ecosystem values: `PyPI`, `npm`, `Go`, `crates.io`, `RubyGems`.

## Tasks

1. Comparators
   - SemVer for `crates.io`; RubyGems comparator with prerelease rules.
   - Test: `1.0.0.pre` < `1.0.0`, `1.0.0.a` < `1.0.0.b`, numeric segments numeric, invalid
     versions never match.
   - Check: `pytest tests/test_matching.py -q`.

2. Yarn and pnpm parsers
   - Yarn v1 (`version "x"` lines) and Berry (`__metadata:`, `version: x`); selector name
     extraction including scopes; workspace entries skipped.
   - pnpm keys `name@version`, `/name/version`, scoped variants, peer suffixes stripped.
   - Test fixture parses and skipped lists.
   - Check: `pytest tests/test_sources.py -q -k "yarn or pnpm"`.

3. Cargo and Gemfile parsers
   - TOML `[[package]]` entries; Gemfile `GEM`/`specs` lines with four-space indentation.
   - Test fixtures and skipped cases.
   - Check: `pytest tests/test_sources.py -q -k "cargo or gemfile"`.

4. Store, matching, SBOM integration
   - Seed `osv_extra.json` advisories for `time` (crates.io) and `rack` (RubyGems) captured
     from OSV; match both; purls `pkg:cargo/time`, `pkg:gem/rack`.
   - Check: `pytest tests/test_matching.py tests/test_sbom.py -q`.

5. CLI, API, dashboard, docs
   - Filenames detected in both loaders; CLI help; picker extensions; README table;
     limits notice; version 0.6.0.
   - Check: `pytest tests/test_cli.py tests/test_api.py tests/test_packaging_docs.py -q`.

6. Verification
   - Full suite; live sync and scan of each new fixture; SBOM purl check.
   - Check: `pytest -q`, four live CLI runs, one CycloneDX inspection.

## Non-goals

No Composer, Pipfile rework, lockfile solving, dashboard redesign, or PyPI publishing
(still waiting on the account sign-in).
