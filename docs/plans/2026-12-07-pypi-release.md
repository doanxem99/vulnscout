# Plan: PyPI trusted-publishing release

Date: 2026-12-07
Status: approved with "start 1, then 2"

## Goal

A pushed `v*` tag builds the sdist and wheel and publishes them to PyPI with OpenID
Connect, so `pip install vulnscout` works and the reusable workflow can pin a release.

## Files

- `.github/workflows/release.yml`
- `RELEASING.md`
- `tests/test_packaging_docs.py`
- `pyproject.toml`, `src/vulnscout/__init__.py` (0.5.2)
- `README.md` install line

## Design

- Trigger: `push` tags `v*`, plus `workflow_dispatch` for a dry run without upload? A manual
  dispatch would need a tag ref; keep tags only.
- Two jobs: `build` (checkout, Python 3.12, build sdist+wheel, `twine check`, upload
  artifacts) and `publish` (download artifacts, `pypa/gh-action-pypi-publish@release/v1`,
  `environment: pypi`, `permissions: id-token: write`).
- No token secret. The PyPI Trusted Publisher record points at owner `doanxem99`, repo
  `vulnscout`, workflow `release.yml`, environment `pypi`.
- `RELEASING.md` states the exact fields, the one-time setup, and the command that cuts a
  release. The README install line becomes `pip install vulnscout` after the first publish.
- Version `0.5.2`; this tag is the first publish candidate.

## Check

`pytest tests/test_packaging_docs.py -q` passes, the workflow YAML parses, and on the PR a
dry tag is not pushed. Publishing itself is verified by `pip download vulnscout==0.5.2`
after you add the trusted publisher and I push the tag.

## Non-goals

No TestPyPI round, no tokens, no Marketplace action, no automatic changelog.
