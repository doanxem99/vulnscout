# CI usage

VulnScout as a pipeline gate. Two pieces: a severity gate on `scan`, and SBOM output.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed and no finding met the gate level |
| `1` | Scan completed and at least one finding met the gate level |
| `2` | Usage, configuration, source or network error; the scan did not run |

The gate is off unless `--fail-on` is passed, so an existing script that ignores exit
codes keeps its behaviour. Errors moved from `1` to `2` in 0.3.0 so a broken scan is never
mistaken for a failing security gate.

## Local gate

```bash
vulnscout sync -r requirements.txt --kev
vulnscout scan -r requirements.txt --fail-on high \
  --sbom vulnscout-sbom.cdx.json --spdx vulnscout-sbom.spdx
echo "exit=$?"
```

Levels: `kev` (only advisories in the CISA KEV list), `critical`, `high`, `medium`,
`any`. `high` includes critical; `medium` includes high and critical.

SBOM files are written even when the gate fails, so the artifacts are available for the
failing run. CycloneDX is JSON 1.5; SPDX is tag-value 2.3. Pass `--sarif <path>` to write a
SARIF 2.1.0 report for `github/codeql-action/upload-sarif`; locations point at the dependency
file because OSV findings have no source line.

## Ignore file

Put documented risk acceptance in `.vulnscout-ignore` in the project root, or pass
`scan --ignore <path>`:

```json
{
  "ignores": [
    {
      "advisory": "GHSA-j8r2-6x86-q33q",
      "package": "requests",
      "reason": "Accepted risk: proxy not used in production",
      "expires": "2027-01-31"
    }
  ]
}
```

`advisory` and `reason` are required. `package` limits the rule to that package name;
`expires` uses `YYYY-MM-DD` and stops applying after that date. Ignored findings are
reported separately in human and JSON output and do not trip `--fail-on`.

## Baseline / only-new-findings mode

Generate a JSON report from the target branch, then gate only new findings:

```bash
vulnscout scan -r requirements.txt --json > main-scan.json
vulnscout scan -r requirements.txt --fail-on high --baseline main-scan.json
```

A finding matches the baseline when its ecosystem, package, version and advisory ID match.
Existing debt is printed under `Existing findings (baseline)` and added to JSON as
`existing_findings`; `new_findings` lists findings that can fail the gate. Unsynced packages
still fail the gate.

## Reusable workflow

```yaml
name: Security

on:
  pull_request:
  push:
    branches: [main]

jobs:
  vulnscout:
    uses: doanxem99/vulnscout/.github/workflows/vulnscout-reusable.yml@v0.9.8
    with:
      requirements-path: requirements.txt
      fail-on: high
    permissions:
      contents: read
      pull-requests: write
```

Inputs:

| Input | Default | Purpose |
| --- | --- | --- |
| `requirements-path` | `requirements.txt` | Any supported input: requirements, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, go.sum, Cargo.lock, Gemfile.lock or composer.lock |
| `fail-on` | `high` | Gate level passed to `scan --fail-on` |
| `vulnscout-source` | `vulnscout==0.9.8` | How the workflow installs VulnScout; pin the version you trust |

The workflow checks out the caller's repository, installs VulnScout, syncs OSV and the KEV
list, scans, uploads `vulnscout-sbom.cdx.json`, `vulnscout-sbom.spdx` and
`vulnscout-report.json`, writes a job summary, comments on the pull request, then fails the
job when the gate trips.

Pin `vulnscout-source` to the same tag as the workflow reference. `@main` gets the newest
code and the newest rules.

## What it does not do

- The reusable workflow does not upload SARIF yet; pass the CLI `--sarif` output to
  `github/codeql-action/upload-sarif` if you need code-scanning annotations. Findings point
  at the dependency file, not a source line.
- No automatic fix, upgrade or PR creation.
- SBOM contents reflect the OSV snapshot at sync time.
