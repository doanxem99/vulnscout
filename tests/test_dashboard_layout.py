"""Browser-level layout, touch and disclosure contracts for the dashboard."""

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


class StaticLLMClient(LLMClient):
    def __init__(self) -> None:
        self.settings = Settings(mode="local")

    def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        match = re.search(r"(?:Advisory ID|ID): ([A-Za-z0-9-]+)", user_prompt)
        citation = match.group(1) if match else "GHSA-unknown"
        if "Question:" in user_prompt:
            payload = {"answer": "The matched advisory is relevant.", "citations": [citation]}
        else:
            payload = {
                "plain_explanation": "The installed version has a published flaw.",
                "recommended_action": "Upgrade to a fixed release.",
                "fixed_version": None,
                "citations": [citation],
            }
        return LLMResponse(json.dumps(payload), 10, 10, 0.0, 0.0)


@pytest.fixture(scope="module")
def dashboard_url(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("dashboard-layout")
    store = OSVStore(tmp / "layout.db")
    store.init_db()
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    store.upsert_advisories_from_osv_batch(
        PACKAGES, {"results": [osv["results"][0], osv["results"][4]]}
    )
    store.upsert_kev_json(json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8")))
    store.sync_ecosystems = lambda ecosystems, client=None: 7
    store.sync_kev = lambda client=None, url=None: 2
    settings = Settings(mode="local", db_path=tmp / "layout.db")
    app = create_app(settings, store=store, llm_client=StaticLLMClient())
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
    assert server.started, "dashboard test server did not start"
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        yield browser
        browser.close()


def scan(page, url):
    page.goto(url, wait_until="load")
    page.click("#scan-button")
    page.wait_for_function(
        """() => {
          const results = document.getElementById('results');
          return results.getAttribute('aria-busy') === 'false'
            && document.querySelectorAll('.package').length > 0;
        }""",
        timeout=30000,
    )
    page.wait_for_timeout(150)


def test_dashboard_width_sweep_and_live_resize(dashboard_url, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    scan(page, dashboard_url)
    for width in (320, 375, 390, 640, 768, 1024, 1280, 1440, 1920):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(80)
        result = page.evaluate(
            """() => {
              const over = document.documentElement.scrollWidth - window.innerWidth;
              const rail = document.querySelector('.rail').getBoundingClientRect();
              const main = document.querySelector('main').getBoundingClientRect();
              const pkg = document.querySelector('.package');
              const actions = pkg.querySelector('.package-actions').getBoundingClientRect();
              const head = pkg.querySelector('.package-head').getBoundingClientRect();
              const records = pkg.querySelector('.package-records').getBoundingClientRect();
              const overlaps = (a, b) => !(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top);
              return {
                over,
                actionsOverlap: overlaps(actions, head) || overlaps(actions, records),
                actionsBeforeRecords: actions.top < records.top,
                composition: window.innerWidth > 1024
                  ? rail.right <= main.left + 1
                  : rail.bottom <= main.top + 1
              };
            }"""
        )
        assert result["over"] <= 0, f"horizontal overflow at {width}px"
        assert not result["actionsOverlap"], f"package action overlap at {width}px"
        assert result["actionsBeforeRecords"], f"actions after records at {width}px"
        assert result["composition"], f"rail/main composition wrong at {width}px"

    for summary in (".advanced > summary", ".glossary > summary"):
        box = page.locator(summary).bounding_box()
        assert box is not None and box["height"] >= 24, f"{summary} target is under 24px"

    page.click("#toggle-all")  # Expand every package before live resizing
    page.wait_for_timeout(50)
    for width in (1920, 768, 320, 1280, 640):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(80)
        assert page.evaluate(
            "document.documentElement.scrollWidth <= window.innerWidth"
        ), f"live resize overflow at {width}px"
        assert (
            page.locator(".package-records:not([hidden])").count()
            == page.locator(".package").count()
        )
    page.close()


def test_dashboard_local_status_does_not_claim_nothing_left_machine(dashboard_url, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    scan(page, dashboard_url)
    text = page.locator("#rail-status").text_content() or ""
    assert "remote model" in text
    assert "Nothing left this machine" not in text
    page.close()


def test_dashboard_coarse_pointer_targets_and_file_input(dashboard_url, browser):
    context = browser.new_context(
        viewport={"width": 390, "height": 844}, has_touch=True, is_mobile=True
    )
    page = context.new_page()
    scan(page, dashboard_url)
    metrics = page.evaluate(
        """() => {
          const height = (selector) => Math.round(document.querySelector(selector).getBoundingClientRect().height);
          const font = (selector) => getComputedStyle(document.querySelector(selector)).fontSize;
          return {
            scan: height('#scan-button'),
            sync: height('#sync-button'),
            file: height('#dependency-file'),
            search: height('#package-search'),
            select: height('#severity-filter'),
            toggle: height('.package-toggle-button'),
            fix: height('.fix-toggle'),
            copy: height('.copy-button'),
            ask: height('#ask-button'),
            advancedSummary: height('.advanced > summary'),
            textareaFont: font('#requirements'),
            searchFont: font('#package-search'),
            selectFont: font('#severity-filter'),
            askFont: font('#question'),
            fileFont: font('#dependency-file'),
          };
        }"""
    )
    for control in (
        "scan",
        "sync",
        "file",
        "search",
        "select",
        "toggle",
        "fix",
        "copy",
        "ask",
        "advancedSummary",
    ):
        assert metrics[control] >= 44, f"{control} is under 44px on coarse pointer"
    for field in ("textareaFont", "searchFont", "selectFont", "askFont"):
        assert float(metrics[field].removesuffix("px")) >= 16, f"{field} under 16px"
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
    assert (
        page.evaluate(
            "getComputedStyle(document.querySelector('.record.is-fresh .stamp-kev')).animationName"
        )
        == "none"
    )
    page.wait_for_timeout(1600)
    assert page.locator(".record.is-fresh").count() == 0
    context.close()


def test_dashboard_sync_refresh_states(dashboard_url, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    page.goto(dashboard_url, wait_until="load")
    page.wait_for_function(
        "() => document.getElementById('sync-status').textContent.includes('Data last updated')"
    )
    page.click("#sync-button")
    page.wait_for_function(
        "() => document.getElementById('sync-status').textContent.includes('Synced')"
    )
    status = page.locator("#sync-status").text_content() or ""
    assert "7 advisories" in status
    assert "2 KEV" in status
    assert page.locator("#sync-button").is_enabled()
    assert page.locator("#sync-button").text_content() == "Refresh data"

    page.route(
        "**/sync",
        lambda route: route.fulfill(
            status=502,
            content_type="application/json",
            body=json.dumps({"detail": "Sync failed: offline"}),
        ),
    )
    page.click("#sync-button")
    page.wait_for_function(
        "() => document.getElementById('sync-status').textContent.includes('Sync failed')"
    )
    assert page.locator("#sync-button").is_enabled()
    assert page.locator("#sync-button").text_content() == "Refresh data"
    page.close()


def test_glossary_explains_security_terms(dashboard_url, browser):
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    page.goto(dashboard_url, wait_until="load")
    glossary = page.locator("details.glossary")
    assert glossary.count() == 1
    assert glossary.evaluate("(node) => node.open") is False
    assert not glossary.locator("dt").first.is_visible()
    summary = glossary.locator("summary")
    summary.focus()
    page.keyboard.press("Enter")
    assert glossary.evaluate("(node) => node.open") is True
    text = glossary.inner_text()
    for term in (
        "Known exploited (KEV)",
        "CVSS",
        "Advisory",
        "Build gate",
        "Minimum and highest fix",
        "Withheld model summary",
    ):
        assert term in text
    assert "Common Vulnerability Scoring System" in text
    page.close()
