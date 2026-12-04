# Plan: reusable workflow self-test

Date: 2026-12-04
Status: approved with phase 4 follow-up ("do both")

## Goal

Prove the reusable VulnScout workflow executes inside Actions by calling it from this
repository against a fixture with no findings.

## Files

- `.github/workflows/vulnscout-selftest.yml`
- `tests/fixtures/sources/clean-requirements.txt`
- `tests/test_packaging_docs.py`

## Design

- Caller job uses `./.github/workflows/vulnscout-reusable.yml` with
  `requirements-path: tests/fixtures/sources/clean-requirements.txt`, `fail-on: high`,
  and `vulnscout-source: git+https://github.com/doanxem99/vulnscout@<github.sha>`.
- Trigger: `workflow_dispatch` plus `push` limited to the workflow files and the fixture,
  so it runs when the workflow changes but not on every unrelated commit.
- Fixture: `attrs==24.1.0`, verified against OSV as having no advisories, so the gate
  exits 0 and the job is green by construction.
- Test asserts the caller exists, references the reusable workflow, passes all three
  inputs, and that the fixture pins a version.

## Check

`pytest tests/test_packaging_docs.py -q` passes, and the PR's own Actions run shows a
`Gate self-test` workflow completing successfully with the SBOM artifact.

## Non-goals

No new gate logic, no PyPI publishing, no dashboard work.
