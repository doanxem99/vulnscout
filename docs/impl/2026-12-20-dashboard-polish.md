# Implementation: dashboard polish and responsive regression tests

Plan: `docs/plans/2026-12-20-dashboard-polish.md`. Version 0.9.6.

## Goal

Close the deferred dashboard findings from 0.9.5: clear the reduced-motion KEV highlight after 1.4s, keep the coarse-pointer file-input filename compact, add a native glossary, and lock responsive/touch/reduced-motion behavior with Playwright tests in CI.

## Files

- `src/vulnscout/dashboard/static/index.html`: remove the reduced-motion gate around the `is-fresh` cleanup; keep `.file-input` out of the coarse 16px font list; make `summary` a coarse 44px target; add footer glossary markup and styles.
- `tests/test_dashboard_layout.py`: real-app Playwright tests for width sweep/live resize, coarse targets and fonts, reduced-motion KEV cleanup, and glossary disclosure behavior.
- `requirements.txt`: pin test-only `playwright==1.66.1`.
- `.github/workflows/ci.yml`: install Playwright Chromium before pytest.
- `DESIGN.md`: update Motion, Components, and Accessibility claims.
- `docs/images/social-preview.png`: 1280x640 GitHub social preview upload asset generated from the compact dashboard.
- `pyproject.toml`, `src/vulnscout/__init__.py`: version 0.9.6.

## Interfaces

- `dashboard_url` pytest fixture: starts the real FastAPI app with a temporary seeded `OSVStore` on an ephemeral localhost port, yields its URL, and stops uvicorn on teardown.
- `browser` pytest fixture: launches headless Playwright Chromium.
- `test_dashboard_width_sweep_and_live_resize`: asserts no horizontal overflow, no action/header/record overlap, actions precede records, and stacking at 1024px and below across widths 320-1920; expands all packages and live-resizes.
- `test_dashboard_coarse_pointer_targets_and_file_input`: asserts 44px heights for interactive controls, 16px form text, and 12px `#dependency-file` filename text on a touch context.
- `test_reduced_motion_clears_kev_highlight`: asserts reduced-motion stamp has no animation and `.record.is-fresh` clears after 1.6s.
- `test_glossary_explains_security_terms`: asserts the native glossary starts closed, opens with Enter on its summary, and exposes six plain-language terms.

## Tasks

- [x] Write implementation document and branch; install test-only Playwright and Chromium.
- [x] Task 1: added `playwright==1.66.1`, CI Chromium install, and `tests/test_dashboard_layout.py`; baseline failed on coarse select 36px, reduced-motion `.is-fresh` persistence, and missing glossary; committed `a25dd9d`. During red run, fixed the test fixture to seed KEV and corrected toggle-all to one click.
- [x] Task 2: removed reduced-motion `is-fresh` gate, kept `.file-input` text at 12px while adding `.file-input` and `.ledger-tools select` to coarse 44px overrides (generic `select` lost to `.ledger-tools select` specificity), added coarse `summary` target, updated `DESIGN.md`; layout tests minus glossary pass 3/3; commit follows.
- [x] Task 3: added native footer `<details class="glossary">` with six terms and responsive styles; behavior test in `tests/test_dashboard_layout.py` opens it with Enter and checks all terms (replaced the plan's static source-text grep test in `test_dashboard_a11y.py` per the test rules); updated `DESIGN.md`; all 4 layout/glossary tests pass; commit follows.
- [x] Task 4: copied 1280x640 social preview to `docs/images/social-preview.png`, bumped version to 0.9.6, added desktop 24px pointer target test for `Advanced` and `Glossary` summaries then padded both summaries to pass; full suite `219 passed`; wheel `dist/vulnscout-0.9.6-py3-none-any.whl` built; detector reports only accepted `cream-palette`; commit follows.

## Final verification

- `tests/test_dashboard_layout.py`: 4 passed (width sweep/live resize, coarse targets/fonts, reduced-motion KEV clear, glossary keyboard disclosure).
- `pytest -q`: 219 passed, 1 existing Starlette deprecation warning.
- `python -m build --wheel`: built `vulnscout-0.9.6-py3-none-any.whl`.
- `impeccable detect`: only accepted `cream-palette` warning; `docs/images/social-preview.png` is 1280x640 PNG.
- Manual browser check: glossary opens desktop/mobile with zero horizontal overflow; touch summary height 44px; desktop summaries raised from 17-18px to >=24px per WCAG 2.5.8 target size.
- Review follow-ups: README Development now lists `pip install -r requirements.txt` and `python -m playwright install chromium` before pytest so local browser tests are runnable; `requirements.txt` pins Playwright's `greenlet==3.5.6` transitive dependency.

## Verification

- `python -m pytest tests/test_dashboard_layout.py -q` (red baseline, then green after fixes).
- `python -m pytest -q` (all tests; expected 219 passed: 215 existing + 4 layout/glossary tests).
- `python -m build --wheel`.
- Design detector on `index.html` (expected only accepted `cream-palette`).

## Accepted risks / shortcuts

- Playwright is a test-only dependency in `requirements.txt`; CI downloads Chromium each run. If CI duration becomes an issue, cache `~/.cache/ms-playwright` in a follow-up.
- Playwright uses the real app but a static fake LLM client; it does not exercise Ollama/network explanations.
- No screen-reader listening pass; accessibility is covered by axe-core, keyboard Playwright flow, and touch checks.
- The social preview cannot be uploaded by GitHub API; the asset ships for manual Settings > Social preview upload.
