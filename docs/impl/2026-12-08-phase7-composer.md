# Implementation: phase 7 Composer

Plan: `docs/plans/2026-12-08-phase7-composer.md`
Goal: `composer.lock` scans match OSV Packagist advisories with `pkg:composer` purls.

## Changes

- `models.py`: Packagist names lowercased, vendor slash preserved.
- `matching.py`: Packagist uses SemVer with optional `v` prefix.
- `sources.py`: `_composer_parts` reads `packages` and `packages-dev`; `dev-*` branches and
  non-SemVer versions are `Not checked`; path and text loaders.
- `sbom.py`: `pkg:composer`.
- `pipeline.py` limits, CLI help, dashboard footer, README table and examples, version 0.7.0.
- Fixtures: `composer.lock` and a trimmed OSV Packagist fixture for guzzle 7.4.0.

## Tasks

- [x] OSV Packagist fixture captured (14 advisories for guzzle 7.4.0).
- [x] Parser and name/version rules (`pytest tests/test_sources.py -q`) — passed.
- [x] Matching and purls (`pytest tests/test_matching.py tests/test_sbom.py -q`) — 57 passed.
- [x] CLI/API/docs/0.7.0 (`pytest -q`) — 184 passed.
- [x] Live smoke: sync 15 advisories, scan 14 findings, purls
  `pkg:composer/guzzlehttp/guzzle@7.4.0` and friends.

## Risks

- `shortcut:` Composer version normalisation is SemVer plus an optional `v`; branch versions
  (`dev-*`) become `Not checked`, not guessed.
- `composer.json` alone is not supported; a lockfile is required.

## Review round

Independent review: 2 findings, 0 P0, 1 P1. Fixed: Packagist ranges with short (`10.0`) and
four-part (`1.2.3.4`) endpoints now compare with a Composer-aware token ordering, including
`v` prefixes and prereleases; composer sections must be lists and at least one must exist,
otherwise `SourceError` instead of a silent empty scan. 187 tests pass; live smoke unchanged.
