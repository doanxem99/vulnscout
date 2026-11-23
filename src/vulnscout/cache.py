"""SQLite-backed cache for LLM responses, keyed by model, prompt and advisory set."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from vulnscout.osv_store import OSVStore


class ResponseCache:
    def __init__(self, db_path: Path):
        self.store = OSVStore(db_path)
        self.store.init_db()

    def make_key(
        self, model: str, prompt_version: str, advisory_ids: list[str], payload: str
    ) -> str:
        material = json.dumps(
            [model, prompt_version, sorted(set(advisory_ids)), payload],
            ensure_ascii=False,
            sort_keys=True,
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def get(self, key: str) -> dict | None:
        return self.store.cache_get(key)

    def set(self, key: str, value: dict) -> None:
        self.store.cache_set(key, value)
