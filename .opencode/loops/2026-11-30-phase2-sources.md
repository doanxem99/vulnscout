# Loop: phase2-sources
Goal: VulnScout scans requirements files, pyproject (PEP 621 and Poetry), poetry.lock, uv.lock, Pipfile.lock, and the installed environment; unpinned entries resolve from the installed environment and are labelled as such in every report.
Check: `python -m pytest -q` exits 0 with every test passing, and `vulnscout scan -r tests/fixtures/sources/pyproject-pep621.toml --no-llm` prints findings or a clear resolution error; `vulnscout scan --installed --no-llm --json` lists distributions with `resolved_from`.
Non-goals: non-Python ecosystems, dependency solving or graph resolution, auto-install, API file parsing, dashboard UI changes, demo re-record.
Budget: 8 iterations / 120k tokens
Plan: docs/plans/2026-11-30-phase2-sources.md
Iteration: 4
Next action: commit, independent review, fix must-fix findings
Log:
- [0] preflight: plan approved; baseline 96 passed on main
- [1] act: Package.resolved_from, parsing allow_unpinned, parse test | observe: 15 passed | check: green
- [2] act: sources.py (pyproject PEP 621 + Poetry, poetry.lock, uv.lock, Pipfile.lock, installed env) + fixtures + tests | observe: 9 passed | check: green
- [3] act: pipeline scan_packages/ask_packages, CLI -r any source + --installed + provenance, API payload | observe: 109 passed | check: green
- [4] act: README inputs table and limits; live smoke | observe: sync pyproject 21 advisories/3 packages, scan 11 findings; --installed 27 packages all labelled | check: green
- [5] act: malformed TOML/JSON now raise SourceError; non-dict sections/entries skipped; version bumped 0.2.0 | observe: 110 passed | check: green
- [6] act: independent review (kimi-k3.1-pro): 11 findings, 0 P0, 4 P1. Fixed P1s (dedupe per name+version, skipped reporting for Poetry git/path/list, Pipfile unpinned, uv local/virtual) and P2s (marker evaluation, === arbitrary equality, locked-version validation, strict pyproject.toml detection, no-match output shows version and provenance, malformed lock files) | observe: 120 passed | check: green
Stop reason: build loop complete; review findings folded
Degraded: none
Finish: branch `feat/phase2-sources` -> PR #2 (both checks green) -> squash-merged to `main`; tag `v0.2.0` pushed; main and tag CI runs green. Main verification: 120 passed; `vulnscout scan -r tests/fixtures/sources/pep621/pyproject.toml` after sync gives 11 findings; `--installed` gives 27 packages, all labelled `resolved_from`.
