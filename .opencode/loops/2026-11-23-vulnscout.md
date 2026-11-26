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
Online mode: implemented and tested end to end. Real calls through the OpenCode Go gateway succeeded after adding the documented `x-opencode-session` header and a VulnScout user agent: 4/4 explanations accepted, correct cited follow-up answer, provider label "OpenCode Go gateway (model deepseek-v4.1-flash)". Zen pay-as-you-go and direct DeepSeek remain selectable by URL.
Benchmark, measured, 3 questions: local qwen2.5:1.5b 5.71 s and $0 per question; online deepseek-v4.1-flash 6.58 s and $0.000313 per question at list prices, grounded share 1.0 both. Matching accuracy 1.0, cache hit 0.71 ms vs 9173.79 ms miss, injection success 0.167 undefended / 0.0 defended.
Demo state: local mode by default; online is one toggle away in the dashboard and costs about 0.03 cents per finding.
Dashboard re-verified live: provider label filled from /health, opt-in notice names the Go gateway, scan button gated on opt-in, online scan rendered 4 records with real prose, console clean, Lighthouse accessibility 1.0 and best practices 1.0. Hardcoded "DeepSeek" status strings removed in favour of the provider label.
Withdrawn advisories: sync now deletes records OSV marks withdrawn, and reconciles advisories indexed before but absent from the latest batch by re-fetching them (corrected records are refreshed, withdrawn or 404 records are dropped). Matching skips withdrawn rows defensively. 91 tests pass; live double sync keeps 55 advisories and 28 findings.
CVSS 3.0: verified that v3.0 and v3.1 share the base formula; official FIRST example vectors added as tests for both versions and scope-changed vectors. v4 still falls back to the qualitative label by design.
Accuracy: hand-labelled `examples/matching_cases.json` (11 cases, derived from published fix boundaries) scores 11/11 through the real store. `vulnscout bench --cases` selects it and the report records `label_source`.
CI: `.github/workflows/ci.yml` runs pytest and CLI smoke on Python 3.12 for push and pull request, installing from the pinned `requirements.lock`. 95 tests pass.
Dashboard demo: `demos/vulnscout-demo.mp4`, 28.8 s, 1280x800 h264, single take: paste a pinned dependency, scan locally, ranked records with fix and source. Cursor sampled: max 31.9 px between rAF samples; one 302 ms sampler gap with 52 px of travel (rAF starvation during a Playwright action), no teleports, no cuts, no secrets on screen. Re-recording exposed and fixed two real issues: plural stemming in Q&A retrieval (proxies did not match Proxy-Authorization) and the page title wrapping at 1280 px. 96 tests pass.
Wheel: built `vulnscout-0.1.0-py3-none-any.whl`, installed it into a clean venv, ran help, mode, sync (55 advisories), scan (28 findings, KEV first), and serve (dashboard HTML served from the wheel). CI now builds the wheel too. Tagged `v0.1.0`. 96 tests pass.
Stop reason:
Degraded: finish review uses a general reviewer (kimi-k3.1-pro), not the impeccable-finish-reviewer agent, which this harness does not ship. Online model calls not exercised against a paid account.
