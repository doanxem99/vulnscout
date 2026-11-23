# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

delegated: FastAPI serves a single self-contained HTML/CSS/JS dashboard. No Node or bundler is installed on the target machine, and the product spec calls for a small dashboard, so a build step would add risk without value.

## Users

Primary user: a developer on their own laptop, running VulnScout over the project's `requirements.txt` before a release or dependency bump. They know Python, not necessarily security. They work alone, in a terminal or a browser on localhost, and want a short ordered list of what to fix first rather than a full advisory archive.

## Product Purpose

Turn a Python vulnerability scan into a ranked action list with a plain-language explanation, the version that fixes each issue, and the source for every claim. Success: the developer knows what to fix first, why, and can verify each statement at its source.

## Positioning

Matching and ranking are deterministic, local, and explainable: ordinary code compares pinned versions against a local OSV copy, and exploitation status comes from the CISA KEV list. An LLM writes only prose, from only the matched advisories, with cited IDs enforced. Local mode is free and offline; online mode is opt-in and says exactly what leaves the machine.

## Operating Context

Python 3.12 project with a `requirements.txt`. The database, OSV advisories, and KEV list live in a local SQLite file. Local mode talks to Ollama on `127.0.0.1:11434`; online mode talks to the DeepSeek API over an OpenAI-compatible endpoint. The tool is also run from the CLI and as a container.

## Capabilities and Constraints

- Version 1 covers Python packages only. A "no match" means no published vulnerability as of the last data update; it does not mean the software is safe.
- Matching and ranking never call a model. The full dependency list never leaves the machine; online mode sends only the question and the matched advisory text.
- Every explanation must cite advisory IDs from the matched set. Unverifiable output is replaced by a deterministic fallback that says so.
- Model output is untrusted: prompt-injection payloads embedded in advisory text are treated as data.
- Self-measurement is part of the product: matching accuracy, explanation groundedness, local-model speed and memory per compression level, local vs online latency and cost, cache speedup, and injection success rate before and after defenses.

## Evidence on Hand

Real captured OSV records and real CISA KEV entries under `tests/fixtures/`, used by the offline test suite. No user testimonials, customer logos, or performance claims exist and none may be fabricated.

## Product Principles

1. Show the source or do not make the claim.
2. Deterministic work stays deterministic; models only write prose.
3. Offline and free is the default; anything that leaves the machine is opt-in and named.
4. Rank by what is actually exploited, then severity, then fixability.
5. Report the tool's own weaknesses, including prompt-injection results, in the product.

## Accessibility & Inclusion

WCAG 2.1 AA: keyboard reachable controls, visible focus, text contrast at least 4.5:1, severity never encoded by color alone, motion respects `prefers-reduced-motion`.
