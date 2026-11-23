# Loop: vulnscout-mvp
Goal: VulnScout turns a Python requirements file into a ranked, source-cited vulnerability action list: local OSV match, KEV-aware ranking, LLM explanation via local Ollama or opt-in DeepSeek, served by CLI, FastAPI and a dashboard, with a benchmark harness that reports accuracy, speed, cost and prompt-injection resistance.
Check: `python -m pytest -q` exits 0; `vulnscout scan examples/requirements.vulnerable.txt` prints ranked findings with citations; `vulnscout bench` writes a report with match accuracy, latency, cost and injection results.
Non-goals: non-Python ecosystems, live advisory scraping beyond the OSV API sync, auth/multi-user, Kubernetes, mobile, real-time monitoring.
Budget: 8 iterations / 120k tokens
Plan: docs/plans/2026-11-23-vulnscout-plan.md
Iteration: 8 (build loop complete; review round in flight)
Next action: fold review findings, commit, final verification run
Log:
- [0] preflight: repo empty, python 3.12, ollama up (llama2 + qwen2.5:1.5b-instruct pulled), network OK, no DeepSeek key yet | check: no code yet
- [1] act: pyproject, config, models, CLI skeleton, captured real OSV+KEV fixtures (55 advisories, CVE-2022-33891 in KEV) | observe: 6 passed | check: green
- [2] act: parsing.py, osv_store.py (CVSS v3 base score, SQLite, sync, KEV) | observe: 14 passed | check: green
- [3] act: matching.py (range semantics, CVE dedupe), ranking.py | observe: 7 passed | check: green
- [4] act: cache.py, llm client/prompts/explain (citation allowlist, contradiction gate, offline fallback) | observe: 17 passed | check: green
- [5] act: qa.py retrieval + answer validation, injection.py suite, closing-tag escape | observe: 8 passed | check: green
- [6] act: bench.py six sections, package derivation, cache speedup | observe: 3 passed | check: green
- [7] act: pipeline.py, api.py, dashboard (impeccable direction: service record book, bone/ink/vermilion), tests | observe: 13 passed; headless captures at 1440 and 500 wide reviewed; detector clean except the deliberately pinned bone palette | check: green
- [8] act: CLI all 6 commands, Dockerfile/compose, README, examples; fixed real bug found end to end: querybatch returns stubs without affected ranges, sync now fetches each full record | observe: 76 passed; live sync 55 advisories + 1790 KEV; live scan 28 findings, 1 KEV; live qwen2.5:1.5b explanations cited and accepted | check: green
Post-loop fixes from measurement: lenient citation-object coercion, null action repair, refusal caching, contradiction check for "do not upgrade", neutral refusal text that never echoes hostile advisory text.
Review round (kimi-k3.1-pro, independent): 15 findings. Fixed: API no longer accepts -r includes; dedupe key includes package; Q&A safety/contradiction gate; downgrade/install-below-fix action rejection; nearest fixed version chosen from the matching branch; KEV table replaced transactionally; LLM JSON decode errors become LLMError; API compression validated; CLI catches the opt-in error; dashboard /ask uses the scanned text; bench clears its cache before timing; test_api no longer reads the environment. Deferred with notes: withdrawn-advisory reconciliation, CVSS 3.0 formula branch, independently hand-labelled matching set.
Final check: 87 passed; live scan 28 findings with the KEV record ranked first.
Docker smoke: image built (python:3.12-slim, non-root), /health and dashboard served, sync + scan + closed-pipe piping verified inside the container. Found and fixed: closed-pipe traceback, raw httpx traceback on sync failure, cisa.gov 403 (official GitHub mirror fallback with source reporting).
Online mode: implemented and unit-tested end to end with fake and mocked clients; provider label and per-provider token prices are configurable. Real Zen call authenticated but returned HTTP 402 (no OpenCode Models credits); the free model hit its free limit; the Go endpoint needs an x-opencode-session that only OpenCode clients hold. Demo state: local mode.
Stop reason:
Degraded: finish review uses a general reviewer (kimi-k3.1-pro), not the impeccable-finish-reviewer agent, which this harness does not ship. Online model calls not exercised against a paid account.
