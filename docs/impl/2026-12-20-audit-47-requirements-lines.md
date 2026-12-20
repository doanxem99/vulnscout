# Implementation: issue #47 — requirements parsing

Plan: `docs/plans/2026-12-20-audit-47-requirements-lines.md`.

- [x] Added parser/source/API tests; red observed missing `parse_requirements_text_report` import.
- [x] Implemented `RequirementParseResult`/report functions, backslash logical lines, `--hash` stripping, option-line skipping, `-e`/`-c` skipped notes, source/API propagation.
- [x] Targeted parser/source/API tests green; full `pytest -q` green (1 existing Starlette warning).
- [ ] Commit, review, PR.
