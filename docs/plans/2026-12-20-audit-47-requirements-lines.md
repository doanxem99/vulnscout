# Issue #47: Normal requirements.txt lines abort the scan

**Goal:** Parse pip/requirements lines safely: join backslash continuations, strip `--hash` options, skip global option lines, and report editable/constraint lines as `Not checked` instead of raising parse errors.

## Files/Interfaces

- `src/vulnscout/parsing.py`: add `RequirementParseResult(packages, skipped)`; add `parse_requirements_text_report`/`parse_requirements_report`; keep existing parse functions returning packages. `_logical_lines` joins trailing `\`; `_strip_hashes` removes `--hash=...`/`--hash ...`; `_read_includes` skips option lines and records `-e/--editable` and `-c/--constraint` notes as `f"{line} ({where}: editable or constraint line)"`.
- `src/vulnscout/sources.py`: `_load_requirements` uses report and returns skipped notes; `load_dependencies_text` requirements fallback returns `LoadedSource(..., skipped=tuple(report.skipped))`.
- `src/vulnscout/api.py`: `_source_for` uses `load_dependencies_text(text, filename or "requirements.txt")` so API reports requirement skip notes through `source.skipped`.

## Tests (red first)

- `tests/test_parsing.py`: option lines skipped; `requests==2.31.0 --hash=sha256:...` parses; backslash-continued hash parses; `-e .`/`-c constraints.txt` produce skipped notes while valid package in same file parses; invalid specs still raise.
- `tests/test_sources.py`: `load_dependencies_text` requirements text with option/hash/editable yields packages + skipped notes.
- `tests/test_api.py`: `/scan` accepts option/hash/editable lines, returns findings, and puts editable note in `not_checked`; existing unpinned error test still passes.

## Verification

Targeted red then green; full `pytest -q`.
