# Issue #51: Unreachable model costs one failed request per finding

**Goal:** After the first connection failure to the model endpoint, later `chat_json` calls on the same `LLMClient` fail immediately with `LLMError` instead of retrying the network for every finding; default local Ollama URL uses `127.0.0.1`.

## Files/Interfaces

- `src/vulnscout/llm/client.py`: `LLMClient` stores first unreachable error string; `chat_json` checks it before HTTP and sets it on `httpx.HTTPError`.
- `src/vulnscout/config.py`: `Settings.local_base_url = "http://127.0.0.1:11434/v1"`.

## Tests (red first)

- `tests/test_llm_explain.py::test_client_stops_retrying_after_connection_failure`: `MockTransport` handler raises `httpx.ConnectError` and counts calls; two `chat_json` calls both raise `LLMError`, handler called once.
- `tests/test_config_models.py`: assert default local URL is `http://127.0.0.1:11434/v1`.

## Verification

Targeted red then green; full `pytest -q`.
