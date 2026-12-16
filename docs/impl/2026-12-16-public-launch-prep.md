# Implementation: public launch prep

Plan: `docs/plans/2026-12-16-public-launch-prep.md`. Version 0.9.4.

## Shipped

- `LICENSE`: Apache License 2.0 text from apache.org; `pyproject.toml` declares
  `license = "Apache-2.0"` and `license-files = ["LICENSE"]`; build backend requires
  `setuptools>=77`; `MANIFEST.in` ships `LICENSE` and `docs/images`.
- README: three live screenshots (scan, triage with computed minimum coverage, Composer
  lockfile with Packagist findings) under `docs/images/`, pruned demo list (keeps the full
  four-part demo and the CLI gate clip; removed four outdated clips), GHCR pull line, and a
  License section.
- `.github/workflows/docker.yml`: build and push `ghcr.io/doanxem99/vulnscout` on `v*` tags
  (`{{version}}` and `latest`) and on manual dispatch (`latest`), `packages: write`.
- `sources.py`: text-lockfile parse errors now replace the temporary path with the uploaded
  filename, closing the pre-PR review P2; test covers poetry/uv/Pipfile malformed uploads.
- Tests: wheel contains `LICENSE`; README screenshot files and License section exist.

## Verification

- `215 passed`.
- Screenshots captured live from 0.9.3 at 1280x800 with the triage filter set to
  known-exploited and minimum fix selected (`FIX 3.1.3`, `fixes 3 of 7; 4 open`).
- Secret scan over all git history: only `.env.example` ever tracked; only match for
  key-like patterns is the test fixture string `sk-test`. Working tree had no `.env`.
- Repository visibility not changed in this commit.

## Pre-PR review round 1 (opencode-go/qwen4-max)

Verdict: changes requested; 215 passed. Fixed before round 2: Dockerfile now copies
`LICENSE` into the image build context; dev extra requires `setuptools>=77`; impl count is
215; the temp-path test also covers the invalid-version `_locked_version` path and asserts
exception chaining.

## Outstanding before public

- Flip repository visibility only after the user's explicit confirmation.
- Make the GHCR package public after the first tagged image is pushed.
- Update repo description/topics/homepage after merge.
