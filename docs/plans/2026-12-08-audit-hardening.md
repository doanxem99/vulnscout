# Plan: audit hardening (performance, exposure, tests, packaging)

Date: 2026-12-08
Status: approved by the user's request to "run agents full test ... and fix that". Findings came
from three read-only audit agents; this document records triage and the fix contract.

## Fix now

### Performance

1. `osv_store.py`: one SQLite connection per batch for advisory lookups and KEV. New
   `get_advisories_for_packages(packages)` (row-value `IN`, chunked) and `kev_ids()`; `match_packages`
   uses both instead of one connect per package and one connect per finding.
2. `osv_store.py` + `cache.py`: `cache_set_many()` with a single commit; `ResponseCache` buffers
   writes and flushes every 100 or on `flush()`, so one scan writes once and cache reads still see
   pending entries.
3. `pipeline.py`: `scan_packages(..., explain_limit=None)`; API passes a cap so one request cannot
   spend minutes in the model.
4. `api.py`: `/scan` caps explanations at `MAX_EXPLANATIONS = 100` and reports
   `explanations_truncated`; `/sbom` matches without ranking; dashboard HTML read once at startup;
   FastAPI version from `__version__`.
5. `llm/client.py`: `LLMClient` keeps one lazily created `httpx.Client` for all calls and exposes
   `close()`; API closes per-request clients.
6. `cli.py`: import `create_app` inside `_cmd_serve` so `vulnscout scan` does not import FastAPI.

### Exposure

7. `api.py`: a request cannot widen online mode. Client `online_opt_in` is ignored; the server's
   configured opt-in is the gate, so an anonymous caller cannot spend the server API key.
8. `api.py`: `requirements_text` capped at 2,000,000 characters and `question` at 10,000 (422 when
   exceeded) before parsing.
9. `docker-compose.yml`: publish `127.0.0.1:8000:8000`; docs state that the API has no auth and must
   not be exposed without a reverse proxy.

### Tests and packaging

10. `tests/test_bench.py`: generated-label accuracy assertion removed; only the hand-labelled case
    asserts accuracy.
11. `tests/test_packaging_docs.py`: build the wheel and assert the dashboard file is a member.
12. `pyproject.toml`: authors, URLs, classifiers, keywords; `MANIFEST.in` for docs/examples/LICENSE.
13. Version strings: `api.py` uses `__version__`; user-agent strings updated.
14. `requirements.lock` stale header comment; `RELEASING.md` example version; `docs/ci.md` inputs.
15. New tests: batched store lookup equals per-package lookup; KEV batch; cache batch persists;
    explain limit; online opt-in escalation refused; body cap; `scan_text`/`ask_text` wrappers;
    prerelease ordering.

## Defer (reported, not fixed)

- GitHub Actions pinned to commit SHAs: needs verified SHAs across four workflows; tag pinning is
  existing practice for a private repo. Track as supply-chain debt.
- SPDX/CycloneDX streaming: response size is proportional to findings; no correctness issue once
  matching is batched.
- `poetry.lock`/platform branch tests beyond the existing coverage: no known defect, P3.

Status: implemented in 0.7.1; see `docs/impl/2026-12-08-audit-hardening.md`. Pagination, KEV
validation, dedupe, text uploads, SPDX fields, specifier checks and the Gem platform suffix moved
from P2/P3 into the fixed set.

## Verification

`python -m pytest -q` green; a 5k-package synthetic scan drops from ~9.4s to under 2s; `/scan`
with 500 packages returns under 3s cold; `pip download vulnscout==0.7.0` unchanged; CI green.

## Non-goals

No new ecosystems, no auth system, no dashboard redesign, no OSV schema changes.
