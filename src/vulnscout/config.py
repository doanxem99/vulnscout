"""Configuration loaded from environment variables and an optional .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from dotenv import dotenv_values

DEFAULT_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


@dataclass(frozen=True)
class Settings:
    mode: str = "local"
    db_path: Path = Path("./data/vulnscout.db")
    local_base_url: str = "http://localhost:11434/v1"
    local_model: str = "qwen2.5:1.5b-instruct"
    online_base_url: str = "https://api.deepseek.com/v1"
    online_model: str = "deepseek-chat"
    online_api_key: str | None = None
    online_opt_in: bool = False
    compression_level: int = 0
    kev_url: str = DEFAULT_KEV_URL
    price_input_per_mtok: float = 0.14
    price_output_per_mtok: float = 0.28

    @property
    def is_online(self) -> bool:
        return self.mode == "online"


_TRUE = {"1", "true", "yes", "on"}


def _flag(value: str | None, default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in _TRUE


def online_provider_label(settings: Settings) -> str:
    """Name the provider that actually receives online text, from the configured URL."""
    parsed = urlparse(settings.online_base_url)
    host = parsed.hostname or settings.online_base_url
    if "opencode.ai" in host:
        if "/go" in parsed.path:
            return f"OpenCode Go gateway (model {settings.online_model})"
        return f"OpenCode Zen gateway (model {settings.online_model})"
    if "deepseek.com" in host:
        return "DeepSeek API"
    return host


def _price(raw_value: str | None, default: float, name: str) -> float:
    if raw_value is None or raw_value.strip() == "":
        return default
    try:
        value = float(raw_value)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number, got {raw_value!r}") from exc
    if value < 0:
        raise ValueError(f"{name} must not be negative")
    return value


def load_settings(env_file: Path | None = None) -> Settings:
    """Build Settings from .env (if present) with real env vars taking precedence."""
    path = env_file if env_file is not None else Path(".env")
    file_values = dotenv_values(path) if path.is_file() else {}

    def raw(name: str) -> str | None:
        value = os.environ.get(name)
        if value is not None:
            return value
        value = file_values.get(name)
        return None if value is None else str(value)

    mode = (raw("VULNSCOUT_MODE") or "local").strip().lower()
    opt_in = _flag(raw("VULNSCOUT_ONLINE_OPT_IN") or raw("VULNSCOUT_ONLINE_ACK"))
    level_raw = raw("VULNSCOUT_COMPRESSION") or "0"
    try:
        level = int(level_raw)
    except ValueError as exc:
        raise ValueError(f"VULNSCOUT_COMPRESSION must be 0, 1 or 2, got {level_raw!r}") from exc
    if level not in (0, 1, 2):
        raise ValueError(f"VULNSCOUT_COMPRESSION must be 0, 1 or 2, got {level}")

    db = raw("VULNSCOUT_DB") or "./data/vulnscout.db"
    api_key = (
        raw("VULNSCOUT_ONLINE_API_KEY")
        or raw("OPENCODE_API_KEY")
        or raw("DEEPSEEK_API_KEY")
        or None
    )
    return Settings(
        mode=mode,
        db_path=Path(db),
        local_base_url=raw("VULNSCOUT_LOCAL_BASE_URL") or "http://localhost:11434/v1",
        local_model=raw("VULNSCOUT_LOCAL_MODEL") or "qwen2.5:1.5b-instruct",
        online_base_url=raw("VULNSCOUT_ONLINE_BASE_URL") or "https://api.deepseek.com/v1",
        online_model=raw("VULNSCOUT_ONLINE_MODEL") or "deepseek-chat",
        online_api_key=api_key,
        online_opt_in=opt_in,
        compression_level=level,
        kev_url=raw("VULNSCOUT_KEV_URL") or DEFAULT_KEV_URL,
        price_input_per_mtok=_price(
            raw("VULNSCOUT_PRICE_INPUT_PER_MTOK"), 0.14, "VULNSCOUT_PRICE_INPUT_PER_MTOK"
        ),
        price_output_per_mtok=_price(
            raw("VULNSCOUT_PRICE_OUTPUT_PER_MTOK"), 0.28, "VULNSCOUT_PRICE_OUTPUT_PER_MTOK"
        ),
    )
