# Plan: phase 5 dashboard and API parity

Date: 2026-12-04
Status: approved by the user with "please do both, one by one"

## Goal

The HTTP API and dashboard accept the same dependency sources as the CLI, expose the
severity gate, and offer SBOM downloads, so npm and Go are usable without the terminal.

## Files

- `src/vulnscout/sources.py`: `load_dependencies_text(content, filename)` sharing the
  existing package-lock and go.sum parsers.
- `src/vulnscout/api.py`: `filename` and `fail_on` on `POST /scan`; `not_checked` and
  `gate` in the response; `POST /sbom` returning CycloneDX JSON or SPDX text.
- `src/vulnscout/dashboard/static/index.html`: file picker, gate selector, gate status,
  SBOM download buttons, ecosystem stamps.
- Tests: `tests/test_sources.py`, `tests/test_api.py`, `tests/test_packaging_docs.py`.
- `README.md`, `docs/ci.md`, version `0.5.0`.

## Interfaces

```python
# sources.py
def load_dependencies_text(content: str, filename: str = "requirements.txt") -> LoadedSource

# api.py
POST /scan  {"requirements_text": str, "filename": str | null, "fail_on": str | null, ...}
            -> findings, explanations, no_match, not_checked, gate
POST /sbom  {"requirements_text": str, "filename": str | null, "format": "cyclonedx" | "spdx"}
            -> application/json or text/plain
```

- `gate` is `null` when `fail_on` is absent, else `{"level", "failed", "count"}`.
- `not_checked` is the skipped list from the source loader.
- `/sbom` matches and ranks only; it never calls a model, so it is fast and offline.

## Tasks

1. Text loaders in `sources.py`
   - Share package-lock and go.sum parsing between path and text entry points.
   - Test: `load_dependencies_text` for npm JSON, go.sum text, requirements text, and an
     unknown filename falls back to requirements.
   - Check: `pytest tests/test_sources.py -q`.

2. API scan parity
   - `filename`, `fail_on`, `not_checked`, `gate`; SourceError maps to HTTP 400.
   - Test: npm lockfile scan returns an npm finding and a failed high gate; go.sum scan
     returns Go findings; unknown fail level rejected by validation.
   - Check: `pytest tests/test_api.py -q`.

3. SBOM endpoint
   - `POST /sbom` with CycloneDX and SPDX responses, no model calls.
   - Test: content type and shape for both formats, purl for npm.
   - Check: `pytest tests/test_api.py -q -k sbom`.

4. Dashboard controls
   - File picker loads text and sends its filename; manual edits clear the filename;
     gate selector; gate status line; CycloneDX and SPDX download buttons; ecosystem
     stamps for non-PyPI findings.
   - Test: static assertions for the new ids and request fields; existing UI tests pass.
   - Check: `pytest tests/test_api.py tests/test_packaging_docs.py -q`.

5. Finish
   - README and ci docs; version 0.5.0.
   - Run the detector on the dashboard, fix findings.
   - Check: `pytest -q`; `impeccable detect --json src/vulnscout/dashboard/static/index.html`.

## Non-goals

- No new ecosystems, no Python manifest parsing beyond what already exists.
- No server-side file upload endpoints; the browser reads the file and sends text.
- No streaming, no auth.

## Risks

- Sending full lockfile text to the API is fine on localhost; online mode still sends only
  the question and matched advisories, never the dependency list.
- npm and Go findings use the same explanation path; prompt wording is already neutral.
