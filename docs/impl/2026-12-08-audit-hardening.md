# Implementation: audit hardening

Plan: `docs/plans/2026-12-08-audit-hardening.md`
Sources: three independent read-only audit agents (bugs, performance, tests/security/packaging)
plus the Phase 7 review. Version 0.7.1.

## Fixed

### Bugs

- `osv_store.py:321`: an empty or malformed KEV payload used to clear the catalog before it
  failed. The payload is now validated first and the existing catalog is kept; a malformed
  primary response falls through to the GitHub mirror.
- `matching.py:213`: dedupe now includes the installed version, so two vulnerable copies of one
  package (nested npm deps, two pins) are both reported.
- `sources.py:378`: yarn alias and Berry protocol selectors resolve the real package
  (`alias@npm:real@^4` -> `real`, `pkg@npm:^1` -> `pkg`).
- `sources.py:115`: a version resolved from the installed environment must satisfy the declared
  range; a stale venv now raises `SourceError` instead of reporting an impossible version.
- `sources.py`: text uploads parse `poetry.lock`, `uv.lock` and `Pipfile.lock`; `pyproject.toml`
  is refused with a message that names the accepted inputs.
- `sources.py:591`: Gemfile platform suffixes with extra tokens
  (`nokogiri (1.19.6-x86_64-linux-gnu)`) are stripped when the suffix starts with a listed platform.
- `osv_store.py:291`: querybatch pagination follows `next_page_token`, so very large scans no
  longer silently keep only the first page.
- `sbom.py`: SPDX packages declare `PackageLicenseConcluded`, `PackageLicenseDeclared` and
  `PackageCopyrightText` as `NOASSERTION`, all mandatory in SPDX 2.3.

### Performance

| Path | Before | After |
| --- | --- | --- |
| `match_packages`, 5k packages / 50k advisories | 9.38s | 1.52s |
| `POST /scan`, 500 packages / 5k findings | 12.37s | 0.31s |
| `POST /sbom`, 500 packages | 11.31s | 0.27s |
| 300 cache writes | 467ms | 10ms |
| `import vulnscout.cli` | ~500ms | 204ms |

- One connection and one row-value query per advisory batch; KEV loaded once into a set.
- `cache_set_many` plus a buffered `ResponseCache` flushed once per scan.
- `/scan` explains at most 100 findings and reports `explanations_truncated`.
- `/sbom` matches without ranking; dashboard HTML is read once at app creation.
- `LLMClient` keeps one HTTP connection pool per scan and closes it.

### Exposure

- A request cannot enable online mode: server-side opt-in is the gate, so an anonymous caller
  cannot spend the server API key.
- `/scan`, `/ask` and `/sbom` reject dependency text over 2,000,000 characters and questions over
  10,000 characters.
- `docker-compose.yml` publishes `127.0.0.1:8000:8000`; README states the API has no auth.

### Tests and packaging

- Wheel build in `test_packaging_docs.py` asserts the dashboard file and console entry point.
- `test_bench.py` no longer asserts accuracy for self-generated labels.
- `pyproject.toml` gains authors, URLs, keywords, classifiers; `MANIFEST.in` ships docs and
  examples in the sdist.
- New tests: batched lookups, KEV guard, cache flush, explain limit, online escalation, body cap,
  pagination, alias selectors, specifier mismatch, text lockfile uploads, Gem platform suffix,
  SPDX license fields, `scan_text`/`ask_text`.

## Deferred

- GitHub Actions pinned by commit SHA: needs verified SHAs across four workflows; kept as
  supply-chain debt for a private repo.
- `_lowest_fixed` still sorts with PEP 440; findings use the per-ecosystem nearest fix from
  `matching.fixed_version_for`. Marked with a `shortcut:` comment.
- Dashboard does not disable the online control when the server has not opted in. The API refuses
  the request and the error text names the exact operator command; changing the control needs a UI
  pass.

## Verification

- `204 passed, 1 warning` on Python 3.12.
- Live sync/scan: composer lock 15 advisories, 14 findings, `pkg:composer` purls; requirements
  example 28 findings, KEV gate exits 1.
- Synthetic performance run as in the table above.
