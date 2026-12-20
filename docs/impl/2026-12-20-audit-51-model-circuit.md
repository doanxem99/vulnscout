# Implementation: issue #51 — model connection circuit breaker

Plan: `docs/plans/2026-12-20-audit-51-model-circuit.md`.

- [x] Added failing client retry/default URL tests; red observed 2 calls and localhost default.
- [x] Cached first unreachable error per `LLMClient` (reset on close); changed both `Settings` and `load_settings` local defaults to `127.0.0.1`.
- [x] Targeted + full `pytest -q` green (1 existing Starlette warning).
- [ ] Commit, review, PR.
