# Plan: dependency update bot

Date: 2026-12-09
Status: implementing at the user's request; model taken from `doanxem99/What_dish_to_cook_today`.

## Goal

Weekly Dependabot PRs for Python dependencies and GitHub Actions, with patch bumps
merged automatically only after the test suite passes. Minor and major bumps stay for a human.

## Why the lockfile is renamed

Dependabot's pip ecosystem only updates `*.txt` files and PEP 621 `pyproject.toml`. The CI pins
live in `requirements.lock`, which Dependabot ignores, so a bot configured today would bump only
`pyproject.toml` floors while CI kept installing the old pins. Renaming the file to
`requirements.txt` makes the bot update what CI actually installs.

## Files

- `.github/dependabot.yml`: pip at `/` weekly on Monday, grouped minor+patch, limit 5; GitHub
  Actions monthly.
- `.github/workflows/dependabot-auto-merge.yml`: on `pull_request` from `dependabot[bot]`, read
  `dependabot/fetch-metadata`; for `version-update:semver-patch` only, install pinned deps, run
  `pytest`, then `gh pr merge --squash --delete-branch`. The workflow runs the tests itself
  instead of relying on required checks, because the repository has no branch protection and
  auto-merge would otherwise merge before CI.
- `requirements.lock` -> `requirements.txt`; update `ci.yml`, `MANIFEST.in`, `README.md`,
  `tests/test_packaging_docs.py`.
- `README.md`: short "Dependency updates" note.

## Verification

- Workflow YAML parses locally; GitHub accepts the workflow on push (CI run appears).
- `pytest -q` green.
- Dependabot config appears under Insights > Dependency graph > Dependabot after merge.

## Non-goals

No Renovate, no auto-merge for minor/major, no branch protection or repo setting changes.
