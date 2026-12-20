# Dashboard polish and responsive regression tests Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the deferred 0.9.5 dashboard findings: clear the reduced-motion KEV highlight, keep the file-input text compact on touch, add a glossary, and lock responsive/touch behavior with browser tests in CI.

**Architecture:** The dashboard stays one self-contained HTML/CSS/JS file served by FastAPI. A new Python Playwright pytest module starts the real app with an in-process uvicorn thread and the existing OSV fixtures, drives Chromium at several widths and touch/reduced-motion contexts, and runs in CI after Chromium is installed.

**Tech Stack:** Python 3.12, pytest, Playwright Python 1.66.1 with Chromium, existing FastAPI app and SQLite OSV fixtures.

**Spec:** Deferred findings from `docs/impl/2026-12-16-compact-responsive-ui.md`, the pre-PR review of PR #36 (P2 responsive tests, P3 file-input coarse font), the 0.9.2 critique item "no glossary for KEV, CVSS, gate or withheld model language", and the reduced-motion KEV persistence finding from the 0.9.2 critique.

## Global Constraints

- Dashboard remains a single HTML file; no external fonts, scripts, or network calls.
- No icons or emoji in code, strings, filenames, logs, or generated output.
- WCAG 2.1 AA: visible focus rings, 4.5:1 body text, native accessible controls, 44px coarse-pointer targets, 16px form text on coarse pointers (except the file-input filename text).
- Desktop controls stay 36px; coarse pointers stay 44px.
- Playwright is test-only in `requirements.txt`; no new runtime dependency in `pyproject.toml`.
- Existing `tests/` pass unchanged; current `pytest -q` baseline is 215 passed.
- Version for this change is `0.9.6` in `pyproject.toml` and `src/vulnscout/__init__.py`.

## Review Focus

- Reduced motion: after a scan, the known-exploited stamp fill must clear after 1.4s even when animations are disabled; no permanent highlight.
- Coarse pointer: all interactive controls remain 44px tall and form text is 16px, but the `<input type="file">` filename text stays 0.75rem (12px), only its selector button is 16px.
- Resize: every tested width from 320px to 1920px and live resizing with all packages open must have no horizontal overflow, no clipped controls, and no overlap between package actions and header/records.
- Glossary: native `<details>`/`<summary>` toggles by keyboard, has visible focus, and explains KEV, CVSS, advisory, build gate, minimum/highest fix, and withheld model summary in plain language.
- CI: Playwright test fails if Chromium is missing; CI installs Chromium before running pytest so the suite runs rather than silently skipping.

## Files

- Modify: `src/vulnscout/dashboard/static/index.html` (CSS, footer glossary, reduced-motion timer, coarse font selector)
- Create: `tests/test_dashboard_layout.py` (Playwright width sweep, live resize, coarse-pointer, reduced-motion tests)
- Modify: `tests/test_dashboard_a11y.py` (glossary terms and native disclosure contract)
- Modify: `requirements.txt` (add `playwright==1.66.1`)
- Modify: `.github/workflows/ci.yml` (install Chromium before pytest)
- Modify: `DESIGN.md` (Motion, Components, Accessibility sections)
- Create: `docs/images/social-preview.png` (1280x640 GitHub social preview asset for manual upload)
- Modify: `pyproject.toml`, `src/vulnscout/__init__.py` (0.9.6)
- Create: `docs/impl/2026-12-20-dashboard-polish.md` (implementation record)

---

### Task 1: Browser test harness and regression tests

**Files:**
- Modify: `requirements.txt` (add `playwright==1.66.1` after `packaging==26.4`)
- Modify: `.github/workflows/ci.yml` (add Playwright Chromium install after dependency install)
- Create: `tests/test_dashboard_layout.py`

**Interfaces:**
- Test fixture `dashboard_server(tmp_path_factory)` yields `http://127.0.0.1:<port>` serving the real `create_app` with `OSVStore` loaded from `tests/fixtures/osv_querybatch.json` results 0 and 4 for `PACKAGES = [requests==2.25.0, pyspark==2.4.0]`.
- Test fixture `browser()` yields a Playwright Chromium browser launched headless.
- Test helper `scan(page, url, touch=False)` opens the URL, clicks `#scan-button`, and waits until `#results[aria-busy="false"]` and `.package` exists.

**Steps:**

- [ ] **Step 1: Add Playwright pytest dependency and CI browser install**

Append to `requirements.txt` in sorted position:
```
playwright==1.66.1
```
In `.github/workflows/ci.yml`, after `Install pinned dependencies`:
```yaml
      - name: Install Playwright Chromium
        run: python -m playwright install --with-deps chromium
```

- [ ] **Step 2: Write failing browser regression tests**

Create `tests/test_dashboard_layout.py` with:
```python
import json
import re
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from playwright.sync_api import sync_playwright

from vulnscout.api import create_app
from vulnscout.config import Settings
from vulnscout.llm.client import LLMClient, LLMResponse
from vulnscout.models import Package
from vulnscout.osv_store import OSVStore

FIXTURES = Path(__file__).parent / "fixtures"
PACKAGES = [
    Package("requests", "2.25.0", "requests==2.25.0"),
    Package("pyspark", "2.4.0", "pyspark==2.4.0"),
]


class TestClient(LLMClient):
    def __init__(self) -> None:
        self.settings = Settings(mode="local")

    def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        match = re.search(r"(?:Advisory ID|ID): ([A-Za-z0-9-]+)", user_prompt)
        citation = match.group(1) if match else "GHSA-unknown"
        payload = {
            "plain_explanation": "The installed version has a published flaw.",
            "recommended_action": "Upgrade to a fixed release.",
            "fixed_version": None,
            "citations": [citation],
        }
        return LLMResponse(json.dumps(payload), 10, 10, 0.0, 0.0)


@pytest.fixture(scope="module")
def dashboard_url(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("dashboard")
    store = OSVStore(tmp / "layout.db")
    store.init_db()
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    store.upsert_advisories_from_osv_batch(
        PACKAGES, {"results": [osv["results"][0], osv["results"][4]]}
    )
    settings = Settings(mode="local", db_path=tmp / "layout.db")
    app = create_app(settings, store=store, llm_client=TestClient())
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        yield browser
        browser.close()


def _scan(page, url):
    page.goto(url, wait_until="load")
    page.click("#scan-button")
    page.wait_for_function(
        """() => {
          const r = document.getElementById('results');
          return r.getAttribute('aria-busy') === 'false' && document.querySelectorAll('.package').length > 0;
        }""",
        timeout=30000,
    )
    page.wait_for_timeout(150)


def test_dashboard_width_sweep_and_live_resize(dashboard_url, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    _scan(page, dashboard_url)
    for width in (320, 390, 640, 768, 1024, 1280, 1920):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(80)
        result = page.evaluate(
            """() => {
              const over = document.documentElement.scrollWidth - window.innerWidth;
              const pkg = document.querySelector('.package');
              const actions = pkg.querySelector('.package-actions').getBoundingClientRect();
              const head = pkg.querySelector('.package-head').getBoundingClientRect();
              const records = pkg.querySelector('.package-records').getBoundingClientRect();
              const overlaps = (a, b) => !(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top);
              return {
                over,
                actionsOverlap: overlaps(actions, head) || overlaps(actions, records),
                actionsBeforeRecords: actions.top < records.top,
                stackedAt1024: window.innerWidth > 1024 || document.querySelector('.rail').getBoundingClientRect().bottom <= document.querySelector('main').getBoundingClientRect().top + 1
              };
            }"""
        )
        assert result["over"] <= 0, f"horizontal overflow at {width}px"
        assert not result["actionsOverlap"], f"package action overlap at {width}px"
        assert result["actionsBeforeRecords"], f"actions after records at {width}px"
        assert result["stackedAt1024"], f"rail/main overlap at {width}px"

    page.click("#toggle-all")  # Collapse all (first package was open)
    page.wait_for_timeout(50)
    page.click("#toggle-all")  # Expand all, then live-resize with all records open
    for width in (1920, 768, 320, 1280, 640):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(80)
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), f"live resize overflow at {width}px"
        assert page.locator(".package-records:not([hidden])").count() == page.locator(".package").count()
    page.close()


def test_dashboard_coarse_pointer_targets_and_file_input(dashboard_url, browser):
    context = browser.new_context(
        viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True
    )
    page = context.new_page()
    _scan(page, dashboard_url)
    metrics = page.evaluate(
        """() => {
          const h = (sel) => Math.round(document.querySelector(sel).getBoundingClientRect().height);
          const fs = (sel) => getComputedStyle(document.querySelector(sel)).fontSize;
          return {
            scan: h('#scan-button'),
            search: h('#package-search'),
            select: h('#severity-filter'),
            toggle: h('.package-toggle-button'),
            fix: h('.fix-toggle'),
            copy: h('.copy-button'),
            ask: h('#ask-button'),
            textareaFont: fs('#requirements'),
            searchFont: fs('#package-search'),
            selectFont: fs('#severity-filter'),
            askFont: fs('#question'),
            fileFont: fs('#dependency-file'),
          };
        }"""
    )
    assert all(metrics[k] >= 44 for k in ("scan", "search", "select", "toggle", "fix", "copy", "ask"))
    assert all(float(metrics[k].replace("px", "")) >= 16 for k in ("textareaFont", "searchFont", "selectFont", "askFont"))
    assert metrics["fileFont"] == "12px"
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    context.close()


def test_reduced_motion_clears_kev_highlight(dashboard_url, browser):
    context = browser.new_context(
        viewport={"width": 1280, "height": 900}, reduced_motion="reduce"
    )
    page = context.new_page()
    page.goto(dashboard_url, wait_until="load")
    page.click("#scan-button")
    page.wait_for_selector(".record.is-fresh", timeout=30000)
    assert page.evaluate("getComputedStyle(document.querySelector('.record.is-fresh .stamp-kev')).animationName") == "none"
    page.wait_for_timeout(1600)
    assert page.locator(".record.is-fresh").count() == 0
    context.close()
```

- [ ] **Step 3: Run tests to verify baseline failures**

Run: `python -m pytest tests/test_dashboard_layout.py -q`
Expected: width sweep passes; coarse test fails on `fileFont == "12px"` (currently `16px`); reduced-motion test fails because `.is-fresh` remains after 1.6s.

- [ ] **Step 4: Commit test harness and failing regressions**

```bash
git add requirements.txt .github/workflows/ci.yml tests/test_dashboard_layout.py
git commit -m "test: add browser layout and reduced-motion regressions"
```

---

### Task 2: Fix reduced-motion KEV clear and coarse file-input font

**Files:**
- Modify: `src/vulnscout/dashboard/static/index.html` (CSS coarse selector block, JS `is-fresh` timeout)
- Modify: `DESIGN.md` (Motion, Accessibility coarse pointer)

**Interfaces:**
- JS scan render always schedules `remove('is-fresh')` after 1400ms; no `reduceMotion` branch.
- Coarse CSS `font-size: 1rem` list includes `.file-input::file-selector-button` but not `.file-input`.
- Coarse CSS `min-height: 2.75rem` list includes `summary` so both `.advanced > summary` and `.glossary > summary` are touch targets.

**Steps:**

- [ ] **Step 1: Implement the two dashboard fixes**

In `src/vulnscout/dashboard/static/index.html`:
- In the `@media (pointer: coarse)` block, add `summary` to the `min-height: 2.75rem` selector list.
- In the same block's `font-size: 1rem` list, remove `.file-input,` so only `.file-input::file-selector-button` stays.
- Remove `var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;` and change the render cleanup to:
```javascript
    window.setTimeout(function () {
      records.querySelectorAll(".is-fresh").forEach(function (node) {
        node.classList.remove("is-fresh");
      });
    }, 1400);
```

- [ ] **Step 2: Update design authority**

In `DESIGN.md`:
- Motion: replace "prefers-reduced-motion: reduce removes the entrance motion but keeps the stamp fill, so the change cue survives." with "prefers-reduced-motion: reduce removes the entrance motion; the known-exploited stamp still holds its fill for 1400ms, then clears."
- Accessibility: qualify coarse pointer text with "file-input filename text stays 0.75rem; its selector button is 1rem".

- [ ] **Step 3: Run layout tests**

Run: `python -m pytest tests/test_dashboard_layout.py -q`
Expected: all three tests pass.

- [ ] **Step 4: Commit fixes**

```bash
git add src/vulnscout/dashboard/static/index.html DESIGN.md
git commit -m "fix: clear KEV highlight in reduced motion and keep file input compact"
```

---

### Task 3: Add glossary and static contract test

**Files:**
- Modify: `src/vulnscout/dashboard/static/index.html` (footer glossary markup and CSS)
- Modify: `tests/test_dashboard_a11y.py` (glossary contract test)
- Modify: `DESIGN.md` (Components and Help documentation mention)

**Interfaces:**
- Footer contains native `<details class="glossary">` with `<summary>Glossary</summary>` and a `<dl>` of six terms: Known exploited (KEV), CVSS, Advisory, Build gate, Minimum and highest fix, Withheld model summary.
- Static test reads the page and asserts each term and the native disclosure structure exist.

**Steps:**

- [ ] **Step 1: Write the failing static glossary test**

Add to `tests/test_dashboard_a11y.py`:
```python
def test_glossary_explains_security_terms_in_a_native_disclosure():
    source = PAGE.read_text(encoding="utf-8")
    assert '<details class="glossary">' in source
    assert "<summary>Glossary</summary>" in source
    for term in (
        "Known exploited (KEV)",
        "CVSS",
        "Advisory",
        "Build gate",
        "Minimum and highest fix",
        "Withheld model summary",
    ):
        assert f"<dt>{term}</dt>" in source
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/test_dashboard_a11y.py::test_glossary_explains_security_terms_in_a_native_disclosure -q`
Expected: FAIL because the glossary markup is absent.

- [ ] **Step 3: Add glossary markup and compact styles**

After the `data-date` span in the footer in `src/vulnscout/dashboard/static/index.html`, add:
```html
      <details class="glossary">
        <summary>Glossary</summary>
        <dl>
          <dt>Known exploited (KEV)</dt>
          <dd>CISA's catalog of vulnerabilities confirmed exploited in the wild. These findings rank first.</dd>
          <dt>CVSS</dt>
          <dd>Common Vulnerability Scoring System base score from 0 to 10; higher is more severe. Without a score, the advisory severity label is used.</dd>
          <dt>Advisory</dt>
          <dd>One published vulnerability record for a package version. A package can have several advisories.</dd>
          <dt>Build gate</dt>
          <dd>Optional failure threshold set with Fail the build on or <code>--fail-on</code>. Exit code 1 means a finding met the threshold.</dd>
          <dt>Minimum and highest fix</dt>
          <dd>Minimum is the top-ranked advisory's fix; highest is the highest published fix for the package. The scope note counts advisories cleared at or below the selected value.</dd>
          <dt>Withheld model summary</dt>
          <dd>Model prose omitted because it cited an unmatched advisory or conflicted with the published fix. The deterministic fix stays.</dd>
        </dl>
      </details>
```

Add CSS before the media queries:
```css
  .glossary {
    margin-top: 0.45rem;
  }

  .glossary > summary {
    cursor: pointer;
    font-family: var(--mono);
    font-size: 0.75rem;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: var(--ink);
  }

  .glossary > summary:focus-visible {
    outline: 2px solid var(--action);
    outline-offset: 3px;
  }

  .glossary dl {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: 0.2rem 0.6rem;
    margin: 0.35rem 0 0;
  }

  .glossary dt {
    font-family: var(--mono);
    font-size: 0.75rem;
    color: var(--ink);
  }

  .glossary dd {
    margin: 0;
  }
```
Inside `@media (max-width: 640px)` add:
```css
    .glossary dl { grid-template-columns: minmax(0, 1fr); }
    .glossary dd { margin-bottom: 0.25rem; }
```

- [ ] **Step 4: Update DESIGN.md and run tests**

Add to `DESIGN.md` Components: `- Glossary: native <details> in the limits footer; six plain-language terms for KEV, CVSS, advisory, build gate, fix choice, and withheld summaries; single-column on narrow screens.`
Run:
`python -m pytest tests/test_dashboard_a11y.py tests/test_dashboard_layout.py -q`
Expected: all pass.

- [ ] **Step 5: Commit glossary**

```bash
git add src/vulnscout/dashboard/static/index.html tests/test_dashboard_a11y.py DESIGN.md
git commit -m "feat: add dashboard glossary for security terms"
```

---

### Task 4: Release metadata, social preview asset, and final verification

**Files:**
- Modify: `pyproject.toml`, `src/vulnscout/__init__.py` (version 0.9.6)
- Create: `docs/images/social-preview.png` (copy generated 1280x640 preview)
- Create: `docs/impl/2026-12-20-dashboard-polish.md`

**Steps:**

- [ ] **Step 1: Bump version and add implementation record**

Set `version = "0.9.6"` in `pyproject.toml` and `__version__ = "0.9.6"` in `src/vulnscout/__init__.py`. Write `docs/impl/2026-12-20-dashboard-polish.md` recording the plan, files, test results, and manual accessibility evidence.

- [ ] **Step 2: Add the social preview asset**

Copy `C:\Windows\Temp\vulnscout-social-preview.png` (1280x640) to `docs/images/social-preview.png`. It is an upload asset for repository Settings > General > Social preview; do not link it in README.

- [ ] **Step 3: Run full verification**

Run:
```bash
python -m pytest -q
```
Expected: all tests pass (215 legacy + 3 layout + 1 glossary, count reported).
Also run:
```bash
python -m build --wheel
```
Expected: wheel builds.

- [ ] **Step 4: Commit release metadata**

```bash
git add pyproject.toml src/vulnscout/__init__.py docs/images/social-preview.png docs/impl/2026-12-20-dashboard-polish.md
git commit -m "release: prepare 0.9.6 dashboard polish"
```
