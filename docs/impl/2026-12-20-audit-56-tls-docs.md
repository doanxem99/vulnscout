# Implementation: issue #56 — TLS proxy documentation

Plan: `docs/plans/2026-12-20-audit-56-tls-docs.md`.

- [x] Added README "Corporate TLS proxies" section documenting httpx certifi default, `SSL_CERT_FILE` bundle setup (bash + PowerShell), and `CERTIFICATE_VERIFY_FAILED` recovery.
- [x] Ran packaging docs test (9/9 passed), committed, reviewed (P2/P3 notes reported only), PR next.

## Verification

- `pytest tests/test_packaging_docs.py -q`: 9 passed.
