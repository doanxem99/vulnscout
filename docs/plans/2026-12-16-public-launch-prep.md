# Plan: public launch prep

Date: 2026-12-16
Status: approved direction (license Apache-2.0 chosen by the user).

## Goal

Prepare VulnScout for a public repository: license, screenshots, cleaned demo list, GHCR image,
repo metadata, a secret scan of history, and the reviewer-reported temp-path fix.

## Files

- `LICENSE`: Apache License 2.0 text.
- `pyproject.toml`: `license = "Apache-2.0"`; `MANIFEST.in` includes `LICENSE`.
- `src/vulnscout/sources.py`: remap temp paths to the upload filename for any `SourceError`
  raised while parsing text lockfiles; test in `tests/test_sources.py`.
- `README.md`: screenshots from the current demo, pruned demo list (keep full demo + gate),
  License section, GHCR container note.
- `docs/images/*.png`: three frames from `demos/vulnscout-full-demo.mp4` (scan, triage, lockfile).
- Remove outdated clips: `vulnscout-dashboard.mp4`, `vulnscout-lockfile-demo.mp4`,
  `vulnscout-cargo-demo.mp4`, `vulnscout-demo.mp4`.
- `.github/workflows/docker.yml`: build and push `ghcr.io/doanxem99/vulnscout` on `v*` tags
  (`{{version}}` and `latest`) and on manual dispatch (`latest`).
- `docs/impl/2026-12-16-public-launch-prep.md`.

## Steps outside git

- Run a secret scan over all git history before visibility changes.
- Update repo description, topics and homepage.
- Dispatch the Docker workflow and verify the GHCR package.
- Do not flip repository visibility until the user confirms.

## Verification

`pytest -q`; wheel contains `LICENSE`; screenshot files render; Docker workflow run succeeds and
the package version appears in GHCR; secret scan reports no matches; history contains no `.env`.
