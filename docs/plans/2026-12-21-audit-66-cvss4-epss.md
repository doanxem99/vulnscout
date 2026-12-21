# Issue #66: CVSS v4 scoring and EPSS exploit likelihood

**Goal:** Score CVSS v4 vectors from OSV severity entries and ingest EPSS exploit-likelihood scores into ranking, reasons, JSON, and human output, with a clear fallback when EPSS is unavailable.

## Files and interfaces

- `pyproject.toml`, `requirements.txt`: add pinned `cvss==3.6` dependency for official CVSS v4 base scoring.
- `src/vulnscout/models.py`: add `epss_score: float | None = None`, `epss_percentile: float | None = None` to `Advisory`.
- `src/vulnscout/osv_store.py`:
  - `cvss_v4_base_score(vector: str) -> float | None` using `cvss.CVSS4`; invalid/non-v4 vectors return `None`.
  - `advisory_from_osv` keeps `CVSS_V3` when present and falls back to `CVSS_V4` when v3 is missing.
  - Add `epss` table to `init_db`.
  - `OSVStore.sync_epss(client=None, cves=None, url=EPSS_API_URL) -> int`: collect CVE aliases from stored advisories unless `cves` supplied, request FIRST EPSS API in batches of 100 (`?cve=...`), upsert `(cve_id, score, percentile, updated_at)`.
  - `get_advisories_for_packages` attaches the highest matching alias EPSS score/percentile to each `Advisory` via `dataclasses.replace`.
- `src/vulnscout/ranking.py`: sort key `(kev, severity weight, EPSS score, fixability, name, advisory id)`; add reason `EPSS x% (percentile y%)` or `EPSS unavailable`.
- `src/vulnscout/pipeline.py`: `advisory_dict` includes `epss_score`, `epss_percentile`.
- `src/vulnscout/cli.py`: `sync --epss`; human output prints `EPSS: x% (percentile y%)` when available.
- `src/vulnscout/sarif.py`: include EPSS in result properties.
- Tests:
  - `tests/test_osv_store.py`: CVSS v4 vectors/invalid, CVSS_V4 preference, EPSS sync + attachment + fallback.
  - `tests/test_ranking.py`: EPSS tie-break and reason/fallback.
  - `tests/test_cli.py`: `sync --epss` and human EPSS line.

## Verification

- `.venv/bin/python -m pytest tests/test_osv_store.py tests/test_ranking.py tests/test_cli.py -q` -> pass
- `.venv/bin/python -m pytest` -> pass
- `.venv/bin/python -m ruff check src tests` -> pass
- `.venv/bin/python -m ruff format --check src/vulnscout/osv_store.py src/vulnscout/ranking.py` -> formatted

## Accepted risks

- `shortcut: EPSS sync is an explicit opt-in network call (`sync --epss`); without it scores are null and ranking falls back to KEV/CVSS/fixability.`
- `shortcut: CVSS v4 uses the `cvss` library base score only; temporal/threat/environmental metrics are ignored.`
- `shortcut: when an advisory has multiple CVE aliases, the highest EPSS score among them is used.`
- `shortcut: EPSS sync fetches CVE aliases currently stored in the local DB; new advisories need a later sync.`
