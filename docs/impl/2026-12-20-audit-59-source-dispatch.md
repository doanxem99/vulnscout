# Implementation: issue #59 — single source dispatch

Plan: `docs/plans/2026-12-20-audit-59-source-dispatch.md`.

- [x] Added `_toml_text`/`_json_text`, text poetry/uv/Pipfile loaders, unified `_load_source`; both public loaders delegate; removed temp-file writes for text uploads.
- [x] Targeted `tests/test_sources.py` + `tests/test_api.py` green; full suite + commit + review/PR next.

## Review follow-up

Review found P2 dead path wrappers/tempfile import left by refactor; removed `_load_requirements`, `_load_yarn_lock`, `_load_pnpm_lock`, `_load_cargo_lock`, `_load_gemfile_lock`, `_load_composer_lock`, `_load_package_lock`, `_load_go_sum`, `_read_json`, and `tempfile` import. Also resolved `base_dir=path.resolve().parent` for relative include paths (P3). Targeted source/API tests green.

## Verification

- `pytest tests/test_sources.py tests/test_api.py -q`: 73 passed.
- Full suite green before cleanup; targeted suite green after cleanup.
