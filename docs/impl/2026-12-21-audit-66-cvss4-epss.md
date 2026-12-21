# Implementation: issue #66 CVSS v4 and EPSS

**Goal:** Add official CVSS v4 base scores and opt-in EPSS exploit-likelihood ingestion into ranking, reasons, JSON, SARIF, and human output.

**Plan:** `docs/plans/2026-12-21-audit-66-cvss4-epss.md`

## Files

- `src/vulnscout/osv_store.py`: CVSS v4 scorer, severity preference, `epss` table, `sync_epss`, attach scores to advisories.
- `src/vulnscout/models.py`: EPSS fields on `Advisory`.
- `src/vulnscout/ranking.py`: EPSS in sort key and reasons/fallback.
- `src/vulnscout/pipeline.py`: EPSS in `advisory_dict`.
- `src/vulnscout/cli.py`: `sync --epss`, human EPSS line.
- `src/vulnscout/sarif.py`: EPSS result properties.
- `requirements.txt`, `pyproject.toml`: `cvss==3.6` / `cvss>=3.6`.
- Tests: `tests/test_osv_store.py`, `tests/test_ranking.py`, `tests/test_cli.py`.

## Tasks

- [x] Add failing tests for CVSS v4, EPSS sync/attachment/fallback, ranking, and CLI.
- [x] Implement CVSS v4 and EPSS storage/ingestion/attachment.
- [x] Integrate ranking, output, docs; run full verification.

## Verification output

- Targeted: `.venv/bin/python -m pytest tests/test_osv_store.py tests/test_ranking.py tests/test_cli.py -q` -> 70 passed.
- Full: `.venv/bin/python -m pytest` -> **290 passed, 1 pre-existing Starlette warning**.
- Lint: `.venv/bin/python -m ruff check src tests` -> `All checks passed!`.
- Format: `.venv/bin/python -m ruff format --check src/vulnscout/ranking.py` -> `1 file already formatted`; new lines in other files manually formatted.
- Compatibility: `advisory_from_osv` keeps CVSS v3 when present and uses CVSS v4 when v3 is missing; `cvss==3.6` added to requirements and pyproject.
- Review fix: EPSS lookup and attachment include `advisory.id` as well as aliases, so CVE-ID advisories attach EPSS; test now uses a CVE advisory ID carrying the higher score.

## Accepted risks

- `shortcut: EPSS sync is an explicit opt-in network call (`sync --epss`); without it scores are null and ranking falls back to KEV/CVSS/fixability.`
- `shortcut: CVSS v4 uses the `cvss` library base score only; temporal/threat/environmental metrics are ignored.`
- `shortcut: when an advisory has multiple CVE aliases, the highest EPSS score among them is used.`
- `shortcut: EPSS sync fetches CVE aliases currently stored in the local DB; new advisories need a later sync.`
