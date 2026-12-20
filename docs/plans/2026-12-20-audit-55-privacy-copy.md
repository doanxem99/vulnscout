# Issue #55: Privacy text wrongly says dependency list is never sent

**Goal:** Correct README, API/CLI notices, and dashboard status copy so local model calls are distinguished from OSV sync, which sends package names and versions to `api.osv.dev`.

**Files:** `README.md`, `src/vulnscout/api.py`, `src/vulnscout/cli.py`, `src/vulnscout/dashboard/static/index.html`, `tests/test_api.py`, `tests/test_dashboard_layout.py`.

**Copy contract:** Local notice says this scan sent no dependency data to a remote model and sync sends package names/versions to OSV; online notice says only question + matched advisories go to the provider for model calls and sync separately sends package names/versions to OSV. Remove absolute "Nothing left this machine"/"full dependency list is never sent" claims.

**Tests (red first):** API scan `notice` has new accurate wording; dashboard post-scan status text matches; full suite.
