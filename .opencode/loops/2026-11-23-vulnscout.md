# Loop: vulnscout-mvp
Goal: VulnScout turns a Python requirements file into a ranked, source-cited vulnerability action list: local OSV match, KEV-aware ranking, LLM explanation via local Ollama or opt-in DeepSeek, served by CLI, FastAPI and a dashboard, with a benchmark harness that reports accuracy, speed, cost and prompt-injection resistance.
Check: `python -m pytest -q` exits 0; `vulnscout scan examples/requirements.vulnerable.txt` prints ranked findings with citations; `vulnscout bench` writes a report with match accuracy, latency, cost and injection results.
Non-goals: non-Python ecosystems, live advisory scraping beyond the OSV API sync, auth/multi-user, Kubernetes, mobile, real-time monitoring.
Budget: 8 iterations / 120k tokens
Plan: docs/plans/2026-11-23-vulnscout-plan.md
Iteration: 0
Next action: get plan, then build stage 1 (parse + OSV local store + match)
Log:
- [0] preflight: repo empty, python 3.12, ollama (llama2 + pulling qwen2.5:1.5b-instruct), network OK (pypi/osv/kev/api.deepseek reachable), no DeepSeek key yet (user will paste into .env) | check: not yet run (no code)
Stop reason:
Degraded: none
