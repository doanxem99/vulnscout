# Issue #48: >= and ~= are scanned at the lowest version

**Goal:** Requirements sources (`load_dependencies` and `load_dependencies_text`) resolve `>=`/`~=` ranges from the installed environment like pyproject.toml, instead of treating the lower bound as the installed version.

## Files/Interfaces

- `src/vulnscout/sources.py`:
  - Add `_requirements_packages(report, where, resolver) -> list[Package]`: exact `==`/bare pins stay pinned; packages whose raw `Requirement` specifier uses `>=` or `~=` go through `_resolve` with the full constraint string, extras/markers and resolver; bare unpinned packages keep existing `_resolve` behavior.
  - `_load_requirements(path, resolver)` uses the helper and returns skipped notes.
  - `load_dependencies_text(content, filename="requirements.txt", resolver=installed_version)` uses the helper for the requirements fallback.

## Test (red first)

`tests/test_sources.py::test_requirements_ranges_resolve_from_environment_like_pyproject`: path and text requirements with `django>=3.2` and `requests~=2.25.0` + resolver `{"django":"4.2","requests":"2.25.0"}` return versions `4.2`/`2.25.0` with `resolved_from == INSTALLED_ENV`; `django==3.2` stays pinned with `resolved_from is None`; range with no installed version raises `SourceError`.

## Verification

Targeted red then green; full `pytest -q`.
