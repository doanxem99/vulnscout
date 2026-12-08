# Loop: audit-hardening
Goal: fix the real defects and hot spots reported by three read-only audit agents without changing behaviour users rely on.
Check: `pytest -q` exits 0; synthetic 5k-package scan under 2s; `/scan` 500 packages under 3s; live gate still exits 1 on a KEV finding.
Budget: 6 iterations / 120k tokens
Plan: docs/plans/2026-12-08-audit-hardening.md
Iteration: 3
Next action: commit, PR, CI, tag 0.7.1, verify PyPI, bump pins
Log:
- [0] perf: batch store lookups, KEV set, cache writes, explain cap | observe: 9.38s -> 1.52s match, 12.37s -> 0.31s /scan | check: green
- [1] bugs: KEV wipe, dedupe versions, yarn aliases, specifier mismatch, text uploads, Gem suffix, pagination, SPDX fields | observe: 202 passed
- [2] packaging/exposure: wheel test, metadata, loopback compose, online escalation, size caps | observe: 202 passed; live sync/scan/gate green
- [3] review: KEV fallback, pagination cap, body-size 413, cache benchmark flush, stronger online test | observe: 204 passed
Stop reason:
Degraded: none
Deferred: workflow SHA pinning; `_lowest_fixed` ecosystem ordering (shortcut comment); dashboard online-control gating (API message names the operator command).
