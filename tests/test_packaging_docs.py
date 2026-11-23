from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_docker_and_readme_files_present_and_complete():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    env_example = (ROOT / ".env.example").read_text(encoding="utf-8")

    assert "python:3.12" in dockerfile
    assert "vulnscout" in dockerfile
    assert "USER vulnscout" in dockerfile
    assert "ollama" in compose
    assert "DeepSeek" in readme
    assert "CISA KEV" in readme
    assert "does not replace one" in readme
    assert "VULNSCOUT_MODE=local" in env_example


def test_example_requirements_is_pinned():
    text = (ROOT / "examples" / "requirements.vulnerable.txt").read_text(encoding="utf-8")
    pins = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    assert pins and all("==" in line for line in pins)


def test_pyproject_declares_console_script_and_package_data():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'vulnscout = "vulnscout.cli:main"' in pyproject
    assert "dashboard/static/*.html" in pyproject
