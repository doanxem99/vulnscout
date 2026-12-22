# VulnScout

A security assistant that turns a dependency vulnerability scan into a clear action list.
Scanners such as `pip-audit` say "30 known vulnerabilities"; VulnScout says which ones
matter, why, and what to do first, with a source next to every claim.

## Demos

- `demos/vulnscout-full-demo.mp4` — full tour in five recorded parts: scan and read, triage and choose the fix, ask a follow-up, load `Cargo.lock` and `composer.lock` through the file picker, and refresh public OSV/KEV data from the dashboard (2 min 22 s).
- `demos/vulnscout-workflow.mp4` — terminal workflow clip: ignore a documented risk, gate only new findings against a baseline, write SARIF, and show EPSS exploit likelihood in ranking (22 s).
- `demos/vulnscout-gate.mp4` — terminal gate: sync, scan a pyproject with `--fail-on high`, exit 1, SBOMs written anyway (51 s).

## Screenshots

![Dashboard after scanning five pinned dependencies](https://raw.githubusercontent.com/doanxem99/vulnscout/main/docs/images/dashboard-scan.png)

*Scan result: one known-exploited issue, package decisions, and per-advisory records.*

![Triage toolbar with severity filter, sort and per-package fix choice](https://raw.githubusercontent.com/doanxem99/vulnscout/main/docs/images/dashboard-triage.png)

*Triage: search, severity filter, sort, and highest vs minimum fix choice with computed coverage.*

![Composer lockfile scan showing Packagist findings](https://raw.githubusercontent.com/doanxem99/vulnscout/main/docs/images/dashboard-lockfile.png)

*Lockfiles: `composer.lock` loaded through the file picker; findings carry the Packagist stamp.*

## What it does

- Reads Python, JavaScript, Go, Rust, Ruby and PHP dependency files and parses pinned
  versions from each.
- Matches each version against a local copy of the OSV vulnerability database in SQLite.
  Plain code does this comparison; no model is involved.
- Ranks findings by exploitation first (CISA KEV), then CVSS severity, then whether a
  fixed version is published.
- Dashboard groups findings into package decisions: the highest published fix, advisory
  count, a copyable upgrade line, and one authoritative FIX per advisory.
- Explains each finding in plain language and names the fixed version, using only the
  matched advisories. Every claim must cite an advisory ID from that set.
- Answers follow-up questions such as "which of these affect file uploads?" from the
  same matched set.
- Reports its own accuracy, speed, cost and prompt-injection resistance.

## Pipeline

1. Read: parse the dependency list.
2. Match: compare versions against the local OSV database. No AI.
3. Rank: severity plus CISA KEV exploitation status.
4. Explain: an LLM writes the explanation from the matched advisories only.
5. Report: an action list with sources.

## Model modes

| | Local (default) | Online (opt-in) |
|---|---|---|
| Model | small open model through Ollama | OpenCode Zen gateway running DeepSeek, or the DeepSeek API directly |
| Internet | not needed | required |
| Cost | free | paid per question |
| Model-call data | none leaves the machine | your question, package names and versions, and matched advisories to the model provider |
| Sync data | downloads public OSV ecosystem archives; dependency list not sent; `--kev` fetches CISA KEV | same |

`vulnscout sync` downloads public OSV ecosystem archives and, with `--kev`, fetches the CISA
KEV list; it does not send your dependency list. Local model calls send nothing remote; online
model calls send the question, package names and versions, and matched advisories to the
configured provider.
Online mode is off until you turn it on, and the notice names the provider that will receive
the text (the dashboard reads it from `GET /health`). Both modes speak an OpenAI-compatible
interface, so switching is configuration.

The default `.env.example` points online mode at the OpenCode Go gateway
(`https://opencode.ai/inference/go/v1`, model `deepseek-v4.1-flash`) and sets the list token
prices for the cost benchmark. The client identifies itself with a VulnScout user agent and
sends a stable `x-opencode-session` header per run, which OpenCode Go requires for routing
and prompt caching. Go bills against your Go allowance; the console may apply peak-hour
multipliers, so the reported cost is a list-price estimate.

To bill against OpenCode Models credits instead, set
`VULNSCOUT_ONLINE_BASE_URL=https://opencode.ai/inference/openai/v1` and the Zen prices
($0.12 / $0.48 per million tokens for `deepseek-v4.1-flash`). To call DeepSeek directly, set
`VULNSCOUT_ONLINE_BASE_URL=https://api.deepseek.com/v1`,
`VULNSCOUT_ONLINE_MODEL=deepseek-chat`, and put the key in `DEEPSEEK_API_KEY`.

## Install

```bash
pip install vulnscout
```

Published from tagged releases with PyPI Trusted Publishing; see [RELEASING.md](RELEASING.md).

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env            # add DEEPSEEK_API_KEY only for online mode
ollama pull qwen2.5:1.5b-instruct

vulnscout sync -r examples/requirements.vulnerable.txt --kev
vulnscout scan -r examples/requirements.vulnerable.txt
vulnscout serve                 # dashboard at http://127.0.0.1:8000
```

Local explanations need Ollama running. Without it, the scan still matches and ranks, and
each explanation is replaced by a deterministic fallback that says the model was
unreachable. `--no-llm` skips explanation calls entirely.

Ranking uses CISA KEV, CVSS v3/v4 base scores, EPSS exploit likelihood when synced, and
fix availability. Run `vulnscout sync --epss` after syncing advisories to ingest EPSS
scores; without EPSS data the ranking falls back to severity and reports `EPSS unavailable`.

If `cisa.gov` rejects the KEV download (it can return 403 for some networks), the sync
falls back to CISA's official GitHub mirror and prints the source it used.

### Corporate TLS proxies

httpx checks its bundled certifi roots and honours `SSL_CERT_FILE`. If an office TLS proxy
re-signs traffic and sync fails with `CERTIFICATE_VERIFY_FAILED`, point `SSL_CERT_FILE` at
your organization's PEM CA bundle before syncing:

```bash
export SSL_CERT_FILE=/path/to/company-ca.pem
vulnscout sync -r requirements.txt --kev
```

In Windows PowerShell: `$env:SSL_CERT_FILE = "C:\path\to\company-ca.pem"`.

## Inputs

`-r` accepts any of these; the format is detected from the file name.

| File | What is read |
| --- | --- |
| `requirements*.txt` | pinned lines; a bare name resolves from the installed environment |
| `pyproject.toml` | PEP 621 `[project].dependencies`, Poetry dependencies and groups; exact pins are kept, ranges resolve from the installed environment |
| `poetry.lock` | exact versions, authoritative |
| `uv.lock` | exact versions, workspace root skipped |
| `Pipfile.lock` | `default` and `develop`, exact versions |
| `package-lock.json` | npm v1, v2 and v3; exact versions, workspace and linked entries skipped |
| `yarn.lock` | yarn v1 and Berry; workspace entries skipped |
| `pnpm-lock.yaml` | pnpm v5 and v9 package keys; peer suffixes stripped |
| `go.sum` | Go module paths and versions, `/go.mod` checksum lines folded in |
| `Cargo.lock` | crates.io packages; local and git packages skipped |
| `Gemfile.lock` | RubyGems specs; platform suffixes stripped |
| `composer.lock` | Packagist packages and dev packages; branch versions skipped |
| `--installed` | every distribution visible to the running interpreter |

Unpinned and range versions resolve from the interpreter running VulnScout, and every
report labels them `resolved_from: installed environment`. Activate the target project's
virtual environment first, or the resolution describes the wrong environment. Lockfiles
are preferred when you have one: nothing is re-solved. Dependencies that cannot be checked
(git, path, url, unpinned Pipfile entries, local uv packages) are printed as
`Not checked: ...` on stderr rather than dropped silently.

```bash
vulnscout scan -r pyproject.toml
vulnscout scan -r poetry.lock
vulnscout scan --installed
```

## CLI

```bash
vulnscout sync -r requirements.txt --kev      # refresh OSV advisories and the KEV list
vulnscout sync --epss                         # refresh EPSS exploit-likelihood scores
vulnscout sync -r pyproject.toml --kev        # any supported input works here too
vulnscout scan -r requirements.txt            # ranked action list with sources
vulnscout scan -r pyproject.toml              # same, from project metadata
vulnscout scan -r package-lock.json           # npm lockfile
vulnscout scan -r yarn.lock                   # yarn v1 or Berry
vulnscout scan -r pnpm-lock.yaml              # pnpm
vulnscout scan -r go.sum                      # Go module checksums
vulnscout scan -r Cargo.lock                  # Rust crates
vulnscout scan -r Gemfile.lock                # Ruby gems
vulnscout scan -r composer.lock               # PHP packages
vulnscout scan --installed                    # what is actually installed here
vulnscout scan -r requirements.txt --json     # machine-readable output
vulnscout scan -r requirements.txt --sarif findings.sarif  # GitHub code scanning
vulnscout scan -r requirements.txt --no-llm   # matching and ranking only
vulnscout scan -r requirements.txt --fail-on high --baseline main-scan.json  # gate only new findings
vulnscout ask -r requirements.txt -q "which of these affect file uploads?"
vulnscout bench                               # accuracy, speed, cost, injection report
vulnscout bench --cases examples/matching_cases.json   # bench against hand labels
vulnscout mode                                # show the current mode
vulnscout mode online --opt-in-deepseek       # enable online mode, with the notice
vulnscout mode local                          # back to offline
```

## API

- `GET /health` returns status, the current mode, and the online provider label.
- `POST /scan` takes `{"requirements_text": "...", "filename": "package-lock.json",
  "fail_on": "high"}`. `filename` selects the parser (requirements, package-lock.json,
  go.sum); `fail_on` adds a `gate` object. The response carries findings, explanations,
  `no_match`, `not_checked`, and the limits notice.
- `POST /ask` takes a question, the dependency text, and the same optional filename, and
  returns a cited answer.
- `POST /sbom` takes the same text plus `{"format": "cyclonedx" | "spdx"}` and returns the
  document. It matches and ranks only and never calls a model.
- `POST /sync` takes optional `requirements_text` and `filename`, plus `kev` (default true)
  and `allow_network` (must be true to confirm the public download). It refreshes the
  relevant public OSV ecosystem archives and CISA KEV list. It returns counts and the new
  `data_updated_at`; it never sends the dependency list to a model. Concurrent syncs return
  409 and network failures return 502.
- `GET /` serves the dashboard, which has a file picker, the gate selector, SBOM
  download buttons, and an `Advisory data` refresh control.

Online mode returns HTTP 400 unless the request opts in and an API key is configured.

## Self-measurement

`vulnscout bench` writes one JSON report with six sections:

- matching: correct yes/no answers on a test set generated from the stored advisories,
  plus precision and recall. Labels generated this way measure pipeline consistency, so
  pass `--cases examples/matching_cases.json` to score against a hand-labelled set instead;
- explanations: share of explanations whose citations all come from the matched set;
- compression levels 0/1/2: elapsed time, peak memory and grounded share per level;
- local vs online: latency, token use and cost per question;
- caching: response time with and without the SQLite cache;
- security: prompt-injection success rate before and after defenses, per payload.

The injection suite embeds instructions in advisory text (override, forged citation,
hide-the-fix, delimiter breakout, fake system prompt, prompt exfiltration). Defenses are
untrusted-data delimiters, a citation allowlist, a fixed-version consistency check, and a
deterministic fallback that withholds output which cannot be verified.

## CI gate and SBOM

`scan` can fail a pipeline and export the scanned inventory:

```bash
vulnscout scan -r requirements.txt --fail-on high \
  --sbom vulnscout-sbom.cdx.json --spdx vulnscout-sbom.spdx \
  --sarif vulnscout.sarif
```

Exit codes: `0` clean, `1` gate tripped, `2` usage, configuration, source or network error.
Gate levels are `kev`, `critical`, `high`, `medium` and `any`; `high` includes critical.
CycloneDX 1.5 JSON, SPDX 2.3 tag-value and SARIF 2.1.0 files are written even when the gate
trips. Upload the SARIF file with `github/codeql-action/upload-sarif` to show findings in
GitHub code scanning.

Documented risk can be ignored with `.vulnscout-ignore` in the project root, or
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

`advisory` and `reason` are required; `package` and `expires` are optional. Expired rules
stop applying automatically. Ignored findings are printed and exported separately and do
not trip `--fail-on`.

For incremental PR gates, generate a baseline JSON report from the target branch and pass
it to `--baseline`:

```bash
vulnscout scan -r requirements.txt --json > main-scan.json
vulnscout scan -r requirements.txt --fail-on high --baseline main-scan.json
```

With `--baseline`, `--fail-on` checks only findings absent from the baseline; existing debt
is listed separately under `Existing findings (baseline)` and JSON adds `new_findings` and
`existing_findings`.

A reusable workflow runs the same thing on push and pull request, uploads the SBOM,
writes a job summary and comments on the PR:

```yaml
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

See [docs/ci.md](docs/ci.md) for the input table and the exit-code contract.

## Docker

```bash
docker compose up --build
```

A prebuilt image is published to GHCR on release tags:
`docker pull ghcr.io/doanxem99/vulnscout:latest`.

The container serves the dashboard on `127.0.0.1:8000` and keeps the SQLite database in
`./data`. Use `Refresh data` in the rail to download public OSV/KEV updates without
dropping to the CLI. The API has no authentication: it binds to loopback on purpose. To expose it on a
network, put it behind an authenticating reverse proxy and change the compose port binding.
A commented `ollama` service is provided; point `VULNSCOUT_LOCAL_BASE_URL` at it to run the
model next to the app.

## Dependency updates

`.github/dependabot.yml` opens weekly grouped PRs for Python pins in `requirements.txt` and the
floors in `pyproject.toml`, and monthly PRs for GitHub Actions. The
`Dependabot auto-merge` workflow installs the updated pins, runs the suite, and squash-merges
patch bumps only. Minor and major bumps wait for a human.

## Limits

- Covers Python, npm/yarn/pnpm, Go, Rust, Ruby and PHP in version 1. Other ecosystems
  are not scanned, and a language without a lockfile or checksum file is not resolved
  for you.
- Ranges and bare names are resolved from the environment running VulnScout, not by a
  dependency solver. Use a lockfile when you need authoritative versions.
- "No match" means no published vulnerability as of the last data update. It does not mean
  the software is safe.
- VulnScout supports a security review; it does not replace one.
- Local model quality depends on the Ollama model and the compression level you choose.
  The benchmark reports what it actually measured on your machine.

## Development

```bash
pip install -r requirements.txt
python -m playwright install chromium   # browser tests, once per machine
python -m pytest -q
```

Build a wheel with `python -m build --wheel`; the wheel ships the dashboard HTML, so
`pip install dist/vulnscout-*.whl` in a clean environment serves the same page.

Tests run offline: captured OSV and CISA KEV records live under `tests/fixtures/`, and model
responses are faked. No network access is required. `requirements.txt` pins the exact
versions CI installs; regenerate it with `pip freeze | grep -v '^-e' > requirements.txt`
after a deliberate dependency change.

## License

Apache License 2.0. See [LICENSE](LICENSE).
