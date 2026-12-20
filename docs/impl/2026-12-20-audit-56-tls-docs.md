# Implementation: issue #56 — TLS proxy documentation

Plan: `docs/plans/2026-12-20-audit-56-tls-docs.md`.

- [x] Added README "Corporate TLS proxies" section documenting httpx certifi default, `SSL_CERT_FILE` bundle setup (bash + PowerShell), and `CERTIFICATE_VERIFY_FAILED` recovery.
- [ ] Run packaging docs test, commit, review, PR.

## Verification

- `pytest tests/test_packaging_docs.py -q` (run after edit).
