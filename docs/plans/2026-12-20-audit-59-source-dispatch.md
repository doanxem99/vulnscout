# Issue #59: Two copies of the file-type dispatch

**Goal:** Use one `_load_source(content, name, label, path, resolver)` dispatch for path and text inputs; poetry/uv/Pipfile text parsing must not write temp files; path loader reads file and delegates.

## Files/Interfaces

- `src/vulnscout/sources.py`: add `_toml_text`/`_json_text`, text loaders `_poetry_lock_text`, `_uv_lock_text`, `_pipfile_lock_text`; unified `_load_source`; `load_dependencies_text` delegates with `path=None`; `load_dependencies` reads UTF-8 and delegates with `path` so `LoadedSource.path` stays set for files. Keep existing public behavior and `SourceError` messages.

## Verification

Targeted source/API tests and full `pytest -q`; poetry/uv/Pipfile text uploads no longer use tempfiles or leak temp paths.
