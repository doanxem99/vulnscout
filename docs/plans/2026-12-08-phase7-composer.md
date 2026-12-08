# Plan: phase 7 Composer

Date: 2026-12-08
Status: approved by the user ("yes, start Composer")

## Goal

`composer.lock` scans through the same pipeline, matching OSV `Packagist` advisories,
with `pkg:composer` purls and the existing gate and SBOM behaviour.

## Decisions

- Input: `composer.lock` JSON; read `packages` and `packages-dev`.
- Ecosystem string: `Packagist`.
- Names: lowercase, vendor slash preserved (`guzzlehttp/guzzle`).
- Versions: SemVer with optional leading `v`; `dev-*` branches and non-SemVer versions
  become `Not checked`.
- Purl type: `composer`, using the full `vendor/name`.
- No Composer solver, no `composer.json` input.

## Files

- `src/vulnscout/models.py`: Packagist naming.
- `src/vulnscout/matching.py`: Packagist version dispatch.
- `src/vulnscout/sources.py`: `_composer_parts`, loaders, registry.
- `src/vulnscout/sbom.py`: composer purl type.
- `tests/fixtures/sources/{composer.lock,osv_composer.json}`
- Tests in `test_sources.py`, `test_matching.py`, `test_sbom.py`, `test_cli.py`, `test_api.py`.
- README, CLI help, dashboard accept `.lock` already, version `0.7.0`.

## Tasks

1. Capture a real OSV Packagist advisory fixture for a vulnerable lock version.
2. Parser and name/version rules; tests.
3. Matching and purls; tests.
4. CLI/API/docs/version; full suite and live smoke.
5. Tag `0.7.0` and publish (trusted publisher is live), then verify install.

## Check

`pytest -q` green; live `sync` + `scan -r composer.lock` prints Packagist findings;
CycloneDX has `pkg:composer/...`; `pip install vulnscout==0.7.0` after publish.

## Non-goals

No `composer.json`, no other ecosystem, no dashboard redesign.
