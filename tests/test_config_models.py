from pathlib import Path

from vulnscout.config import load_settings
from vulnscout.models import Advisory, AffectedRange, Finding, Package


def test_default_settings_are_local_and_opt_in_false(tmp_path: Path, monkeypatch):
    for name in ("VULNSCOUT_MODE", "VULNSCOUT_ONLINE_OPT_IN", "VULNSCOUT_ONLINE_ACK"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("VULNSCOUT_LOCAL_BASE_URL", raising=False)
    s = load_settings(env_file=tmp_path / "nonexistent.env")
    assert s.mode == "local"
    assert s.online_opt_in is False
    assert s.online_api_key is None
    assert s.local_base_url == "http://127.0.0.1:11434/v1"


def test_settings_read_env_file_and_env_wins(tmp_path: Path, monkeypatch):
    env = tmp_path / "test.env"
    env.write_text(
        "VULNSCOUT_MODE=online\nVULNSCOUT_ONLINE_OPT_IN=1\nVULNSCOUT_DB=./x.db\n", encoding="utf-8"
    )
    s = load_settings(env_file=env)
    assert s.mode == "online"
    assert s.online_opt_in is True
    assert s.db_path == Path("./x.db")
    monkeypatch.setenv("VULNSCOUT_MODE", "local")
    assert load_settings(env_file=env).mode == "local"


def test_compression_level_validated(tmp_path: Path, monkeypatch):
    import pytest

    monkeypatch.setenv("VULNSCOUT_COMPRESSION", "7")
    with pytest.raises(ValueError, match="0, 1 or 2"):
        load_settings(env_file=tmp_path / "none.env")


def test_models_roundtrip():
    pkg = Package(name="requests", version="2.25.0", raw_line="requests==2.25.0")
    adv = Advisory(
        "GHSA-1",
        "requests",
        "sum",
        "det",
        ("CVE-1",),
        7.5,
        (AffectedRange("0", "2.31.0", None),),
        "2.31.0",
        (),
    )
    f = Finding(package=pkg, advisory=adv, in_kev=True, rank=1, reasons=("CISA KEV",))
    assert f.package.name == "requests"
    assert f.advisory.fixed_version == "2.31.0"
    assert f.advisory.severity == "high"
