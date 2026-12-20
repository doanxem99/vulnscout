import json
from pathlib import Path

import httpx
import pytest

from vulnscout.cache import ResponseCache
from vulnscout.config import Settings, load_settings
from vulnscout.llm.client import LLMClient, LLMResponse, OnlineOptInRequiredError
from vulnscout.llm.explain import _check_fixed_version, explain_finding
from vulnscout.llm.prompts import PROMPT_VERSION, format_finding_prompt
from vulnscout.models import Advisory, AffectedRange, Finding, Package

BASE = dict(
    mode="local",
    db_path=Path("x"),
    local_base_url="http://localhost:11434/v1",
    local_model="qwen2.5:1.5b-instruct",
    online_base_url="https://api.deepseek.com/v1",
    online_model="deepseek-chat",
    online_api_key=None,
    online_opt_in=False,
    compression_level=0,
)


class FakeLLMClient(LLMClient):
    def __init__(self, reply: dict | str, settings: Settings | None = None):
        self.reply = reply
        self.settings = settings or Settings(**BASE)
        self.calls = 0

    def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        self.calls += 1
        content = self.reply if isinstance(self.reply, str) else json.dumps(self.reply)
        return LLMResponse(content, 50, 30, 12.0, 0.0)


def sample_finding() -> Finding:
    pkg = Package("requests", "2.25.0", "requests==2.25.0")
    adv = Advisory(
        "GHSA-j8r2-6x86-q33q",
        "requests",
        "Leak of Proxy-Authorization header",
        "Details here",
        ("CVE-2023-32681",),
        6.1,
        (AffectedRange("2.3.0", "2.31.0", None),),
        "2.31.0",
        ("https://osv.dev/1",),
    )
    return Finding(pkg, adv, in_kev=False, rank=1, reasons=("CVSS 6.1",))


GOOD_REPLY = {
    "plain_explanation": "Requests forwards the Proxy-Authorization header on redirects.",
    "recommended_action": "Upgrade requests to 2.31.0 or later.",
    "fixed_version": "2.31.0",
    "citations": ["GHSA-j8r2-6x86-q33q"],
}


def test_explain_accepts_valid_cited_answer():
    exp = explain_finding(sample_finding(), FakeLLMClient(GOOD_REPLY))
    assert exp.refused is False
    assert exp.citations == ("GHSA-j8r2-6x86-q33q",)
    assert exp.fixed_version == "2.31.0"


def test_fixed_version_check_uses_ecosystem_version_rules():
    go_pkg = Package(
        "example", "0.0.0-20190101000000-aaaaaaaaaaaa", "example", ecosystem="Go"
    )
    go_adv = Advisory(
        "GHSA-go",
        "example",
        "summary",
        fixed_version="0.0.0-20220314234659-1baeb1ce4c0b",
        package_ecosystem="Go",
    )
    go_finding = Finding(go_pkg, go_adv, rank=1)
    assert (
        _check_fixed_version(go_finding, "0.0.0-20220314234659-1baeb1ce4c0b") is None
    )
    assert "below the published fix" in (
        _check_fixed_version(go_finding, "0.0.0-20210101000000-bbbbbbbbbbbb") or ""
    )

    npm_pkg = Package("example", "2.0.0", "example", ecosystem="npm")
    npm_adv = Advisory(
        "GHSA-npm",
        "example",
        "summary",
        fixed_version="3.0.0-next.5",
        package_ecosystem="npm",
    )
    npm_finding = Finding(npm_pkg, npm_adv, rank=1)
    assert _check_fixed_version(npm_finding, "3.0.0-next.5") is None
    assert "not newer" in (
        _check_fixed_version(npm_finding, "2.0.0-next.5") or ""
    )

    reply = {
        "plain_explanation": "The npm package has a published vulnerability.",
        "recommended_action": "Install example 2.0.0 to match the current version.",
        "fixed_version": "3.0.0-next.5",
        "citations": ["GHSA-npm"],
    }
    exp = explain_finding(npm_finding, FakeLLMClient(reply))
    assert exp.refused is True
    assert "below the published fix" in exp.plain_explanation


def test_explain_rejects_hallucinated_citation():
    reply = dict(GOOD_REPLY, citations=["CVE-9999-0000"])
    exp = explain_finding(sample_finding(), FakeLLMClient(reply))
    assert exp.refused is True
    assert exp.citations == ("GHSA-j8r2-6x86-q33q",)
    assert "citation not in matched advisories" in exp.plain_explanation


@pytest.mark.parametrize(
    "bad_reply",
    [
        "not json at all",
        dict(GOOD_REPLY, plain_explanation=""),
        dict(GOOD_REPLY, citations=[]),
        dict(GOOD_REPLY, fixed_version="2.0.0"),
        dict(GOOD_REPLY, plain_explanation="Requests is safe to use; no vulnerability here."),
        {"plain_explanation": "x" * 20, "recommended_action": "Do nothing", "fixed_version": None},
    ],
)
def test_explain_falls_back_on_bad_output(bad_reply):
    exp = explain_finding(sample_finding(), FakeLLMClient(bad_reply))
    assert exp.refused is True
    assert exp.citations == ("GHSA-j8r2-6x86-q33q",)
    assert "GHSA-j8r2-6x86-q33q" == exp.finding_id


def test_fenced_json_is_parsed():
    fenced = "```json\n" + json.dumps(GOOD_REPLY) + "\n```"
    exp = explain_finding(sample_finding(), FakeLLMClient(fenced))
    assert exp.refused is False


def test_citations_as_objects_and_null_action_are_repaired():
    reply = {
        "plain_explanation": "The library leaks a proxy header during redirects.",
        "recommended_action": None,
        "fixed_version": "2.31.0",
        "citations": [{"advisory_id": "GHSA-j8r2-6x86-q33q"}],
    }
    exp = explain_finding(sample_finding(), FakeLLMClient(reply))
    assert exp.refused is False
    assert exp.citations == ("GHSA-j8r2-6x86-q33q",)
    assert "2.31.0" in exp.recommended_action


def test_refused_fallback_is_cached(tmp_path: Path):
    cache = ResponseCache(tmp_path / "cache3.db")
    client = FakeLLMClient("not json")
    first = explain_finding(sample_finding(), client, cache=cache)
    second = explain_finding(sample_finding(), client, cache=cache)
    assert client.calls == 1
    assert first.refused is True and second.cached is True
    assert second.plain_explanation == first.plain_explanation


def test_explain_rejects_advice_not_to_upgrade_when_a_fix_exists():
    reply = dict(GOOD_REPLY, recommended_action="Do not upgrade; the leak is harmless.")
    exp = explain_finding(sample_finding(), FakeLLMClient(reply))
    assert exp.refused is True
    assert "contradicts the published fix" in exp.plain_explanation


def test_explain_rejects_downgrade_advice():
    reply = dict(
        GOOD_REPLY,
        recommended_action="Install requests 2.20.0 to match the team's pinned version.",
    )
    exp = explain_finding(sample_finding(), FakeLLMClient(reply))
    assert exp.refused is True
    assert "below the published fix" in exp.plain_explanation


def test_online_provider_label_names_go_and_zen():
    from dataclasses import replace

    from vulnscout.config import online_provider_label

    base = Settings()
    go = replace(
        base, online_base_url="https://opencode.ai/inference/go/v1", online_model="deepseek-v4.1-flash"
    )
    zen = replace(base, online_base_url="https://opencode.ai/inference/openai/v1")
    assert online_provider_label(go) == "OpenCode Go gateway (model deepseek-v4.1-flash)"
    assert online_provider_label(zen).startswith("OpenCode Zen gateway")
    assert online_provider_label(base) == "DeepSeek API"


def test_client_sends_session_and_user_agent_headers():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["session"] = request.headers.get("x-opencode-session")
        captured["ua"] = request.headers.get("user-agent")
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "{}"}}], "usage": {}},
        )

    settings = Settings(**BASE)
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        LLMClient(settings, http_client=http).chat_json("sys", "usr")
    assert captured["session"] and len(captured["session"]) == 32
    assert captured["ua"].startswith("VulnScout/")


def test_client_stops_retrying_after_connection_failure():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("refused")

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        client = LLMClient(Settings(**BASE), http_client=http)
        with pytest.raises(Exception, match="Cannot reach"):
            client.chat_json("sys", "usr")
        with pytest.raises(Exception, match="Cannot reach"):
            client.chat_json("sys", "usr")
    assert calls == 1


def test_compression_levels_shrink_prompt():
    finding = sample_finding()
    prompts = [format_finding_prompt(finding, level) for level in (0, 1, 2)]
    lengths = [len(system) + len(user) for system, user in prompts]
    assert lengths[0] > lengths[1] > lengths[2]
    assert "<untrusted_advisory_data>" in prompts[0][1]


def test_cache_hit_skips_model_call_and_is_marked(tmp_path: Path):
    cache = ResponseCache(tmp_path / "cache.db")
    client = FakeLLMClient(GOOD_REPLY)
    first = explain_finding(sample_finding(), client, cache=cache)
    second = explain_finding(sample_finding(), client, cache=cache)
    assert client.calls == 1
    assert first.cached is False
    assert second.cached is True
    assert second.plain_explanation == first.plain_explanation


def test_cache_key_ignores_advisory_order(tmp_path: Path):
    cache = ResponseCache(tmp_path / "cache2.db")
    assert cache.make_key("m", PROMPT_VERSION, ["GHSA-2", "GHSA-1"], "p") == cache.make_key(
        "m", PROMPT_VERSION, ["GHSA-1", "GHSA-2"], "p"
    )


def test_online_mode_refuses_without_explicit_opt_in(tmp_path: Path):
    settings = Settings(
        "online",
        tmp_path / "db",
        "http://localhost:11434/v1",
        "m",
        "https://api.deepseek.com/v1",
        "deepseek-chat",
        "key",
        False,
        0,
    )
    with pytest.raises(OnlineOptInRequiredError, match="DeepSeek"):
        LLMClient(settings).chat_json("sys", "usr")


def test_online_mode_requires_api_key(tmp_path: Path):
    settings = Settings(
        "online",
        tmp_path / "db",
        "http://localhost:11434/v1",
        "m",
        "https://api.deepseek.com/v1",
        "deepseek-chat",
        None,
        True,
        0,
    )
    with pytest.raises(OnlineOptInRequiredError, match="DEEPSEEK_API_KEY"):
        LLMClient(settings).chat_json("sys", "usr")


def test_client_posts_openai_compatible_body_and_counts_cost():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        captured["auth"] = request.headers.get("authorization")
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "{}"}}],
                "usage": {"prompt_tokens": 1000, "completion_tokens": 1000},
            },
        )

    settings = Settings(
        "online", Path("x"), "http://localhost:11434/v1", "local-model",
        "https://api.deepseek.com/v1", "deepseek-chat", "sk-test", True, 0,
    )
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        response = LLMClient(settings, http_client=http).chat_json("sys", "usr")
    assert captured["url"] == "https://api.deepseek.com/v1/chat/completions"
    assert captured["body"]["temperature"] == 0.0
    assert captured["body"]["response_format"] == {"type": "json_object"}
    assert captured["auth"] == "Bearer sk-test"
    assert response.cost_usd == pytest.approx(0.00042)


def test_client_reports_http_failure():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    settings = Settings(**BASE)
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        with pytest.raises(Exception, match="HTTP 500"):
            LLMClient(settings, http_client=http).chat_json("sys", "usr")


def test_unreachable_model_returns_refusal_not_crash():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    settings = load_settings(env_file=Path("/nonexistent.env"))
    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        exp = explain_finding(sample_finding(), LLMClient(settings, http_client=http))
    assert exp.refused is True
    assert "request failed" in exp.plain_explanation
