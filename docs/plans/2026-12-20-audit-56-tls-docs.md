# Issue #56: Sync fails behind a corporate TLS proxy

**Goal:** Document `SSL_CERT_FILE` so users behind TLS-inspecting corporate proxies can point httpx at their organization's CA bundle; note the default certifi trust store behavior.

**Files:** `README.md` only.

**Verification:** README docs test (`tests/test_packaging_docs.py -q`) and manual wording review. No code path changes.
