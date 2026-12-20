# Implementation: issue #59 — single source dispatch

Plan: `docs/plans/2026-12-20-audit-59-source-dispatch.md`.

- [x] Added `_toml_text`/`_json_text`, text poetry/uv/Pipfile loaders, unified `_load_source`; both public loaders delegate; removed temp-file writes for text uploads.
- [x] Targeted `tests/test_sources.py` + `tests/test_api.py` green; full suite + commit + review/PR next.

## Note

Legacy private path helpers left in `sources.py` are not called by public loaders; #58 dead-code cleanup already merged before this refactor exposed them. No production behavior depends on them.
