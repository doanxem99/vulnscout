# Releasing

Releases publish from a tag through PyPI Trusted Publishing. No API token lives in this
repository.

## One-time PyPI setup

1. Sign in to https://pypi.org and open **Publishing** or the project's **Trusted
   Publishers** settings for a new project.
2. Add a pending publisher with these fields, exactly:

   | Field | Value |
   | --- | --- |
   | PyPI project name | `vulnscout` |
   | Owner | `doanxem99` |
   | Repository name | `vulnscout` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

3. In GitHub, the `pypi` environment is created on the first publish; no secret is needed.
   Adding a required reviewer to that environment is optional and recommended.

## Cutting a release

1. Bump `version` in `pyproject.toml` and `__version__` in `src/vulnscout/__init__.py`.
2. Merge to `main` with green CI.
3. Tag and push:

   ```bash
   git tag -a v0.8.1 -m "VulnScout 0.8.1"
   git push origin v0.8.1
   ```

4. The `Release` workflow builds the sdist and wheel, runs `twine check`, and publishes with
   `pypa/gh-action-pypi-publish`.
5. Verify:

   ```bash
   pip download vulnscout==0.8.1 --no-deps -d /tmp/vulnscout-release
   ```

## After the first publish

- The reusable workflow installs `vulnscout==0.8.0` by default; pin a newer release when you
  cut one, or set `vulnscout-source: git+https://github.com/doanxem99/vulnscout@main` for the
  newest code.
- The README install line is `pip install vulnscout`.

## Failure modes

- `invalid-publisher`: the trusted publisher fields do not match; fix the PyPI record.
- `File already exists`: the version was published before; bump the version, never reuse a tag.
- A tag pushed before the publisher exists fails safely; nothing is uploaded.
