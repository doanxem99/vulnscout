# Phase 2 plan: all Python dependency sources

Date: 2026-11-30
Status: awaiting approval

## Goal

`vulnscout scan` accepts any common Python dependency source, not only a pinned
`requirements.txt`, and resolves unpinned entries from the installed environment.

## Decisions already made

- Phase 2A only: Python sources. No npm/Go/Rust yet.
- Unpinned entries resolve from the installed environment and are labelled as such in
  every report (`resolved_from`), never silently.
- Lockfiles are authoritative: their versions are used as written, with no re-resolution.

## Formats

| Input | Rule |
| --- | --- |
| `requirements*.txt` | existing parser; bare names resolve from installed env when allowed |
| `pyproject.toml` | PEP 621 `[project].dependencies`, plus Poetry `[tool.poetry.dependencies]` and `[tool.poetry.group.<name>.dependencies]`; exact pins kept, ranges resolve from installed env |
| `poetry.lock` | `[[package]]` name + version |
| `uv.lock` | `[[package]]` name + version, skipping the workspace root and editable entries |
| `Pipfile.lock` | `default` and `develop` maps, `version` field `"==x.y.z"` |
| installed environment | every distribution visible to the running interpreter |

Detection by filename. Unknown files fall back to requirements parsing.

## Files

Create:
- `src/vulnscout/sources.py`
- `tests/test_sources.py`
- `tests/fixtures/sources/pyproject-pep621.toml`
- `tests/fixtures/sources/pyproject-poetry.toml`
- `tests/fixtures/sources/poetry.lock`
- `tests/fixtures/sources/uv.lock`
- `tests/fixtures/sources/Pipfile.lock`
- `tests/fixtures/sources/requirements-unpinned.txt`

Modify:
- `src/vulnscout/models.py` (add `Package.resolved_from: str | None = None`)
- `src/vulnscout/parsing.py` (allow unpinned lines without inventing a version)
- `src/vulnscout/pipeline.py`, `src/vulnscout/cli.py`
- `src/vulnscout/api.py` (provenance in serialized packages)
- `README.md`

## Interfaces

```python
# sources.py
class SourceError(ValueError): ...

@dataclass(frozen=True)
class LoadedSource:
    packages: list[Package]
    kind: str
    path: Path | None

def installed_version(name: str) -> str | None: ...
def load_dependencies(path: Path) -> LoadedSource: ...
def scan_installed() -> list[Package]: ...
```

- `parsing.parse_requirements_text(content, base_dir=None, allow_includes=True, allow_unpinned=False)`
- `parsing.parse_requirements(path, allow_includes=True, allow_unpinned=False)`
- `sources.SourceError` is caught by the CLI and the API alongside `RequirementParseError`.

## Tasks

1. Provenance + parser change
   - Add `resolved_from` to `Package`; `allow_unpinned` in `parsing`.
   - Test: bare `flask` with `allow_unpinned=True` yields version `""`; with the default it
     still raises; `flask<4` still raises.
   - Check: `pytest tests/test_parsing.py -q`.

2. `pyproject.toml`
   - PEP 621 and Poetry sections; skip the `python` key; exact pins bypass the resolver.
   - Test: fixture paths produce expected names/versions with a fake resolver; a range with
     no installed version raises `SourceError` naming the package.
   - Check: `pytest tests/test_sources.py -q -k pyproject`.

3. Lockfiles
   - poetry.lock, uv.lock, Pipfile.lock parsers.
   - Test: each fixture yields exact packages, uv skips the root package.
   - Check: `pytest tests/test_sources.py -q -k lock`.

4. Installed environment
   - `scan_installed()`; `scan --installed`; `ask --installed`.
   - Test: fake distribution list yields packages marked `resolved_from="installed environment"`.
   - Check: `pytest tests/test_sources.py -q -k installed`.

5. CLI wiring and provenance
   - `sync`, `scan`, `ask` load any supported path; `-r` stays the flag; `--installed` drops it.
   - JSON includes `resolved_from`; human output appends `(resolved from installed environment)`.
   - Test: CLI scan of the pyproject fixture with a monkeypatched resolver; JSON field present.
   - Check: `pytest tests/test_cli.py -q`.

6. Docs and full verification
   - README input table and the installed-environment caveat (run from the project venv).
   - Check: `python -m pytest -q` all green; `vulnscout scan -r tests/fixtures/sources/pyproject-pep621.toml --no-llm`
     prints findings or explicitly reports resolution failures.

## Non-goals

- No multi-ecosystem support.
- No dependency resolution or graph solving; only "what version is installed".
- No automatic installation.
- API keeps accepting requirements-style text; file parsing is CLI-side.

## Limits to state in the report

- The installed environment is the interpreter running VulnScout. Users must activate the
  target venv, or the resolution describes the wrong environment.
- Poetry constraints other than exact pins are resolved by the installed version, not by
  Poetry's solver; `poetry.lock` is the recommended input.
