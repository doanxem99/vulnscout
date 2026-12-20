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


def test_reusable_workflow_and_ci_docs_exist():
    workflow = (
        ROOT / ".github" / "workflows" / "vulnscout-reusable.yml"
    ).read_text(encoding="utf-8")
    docs = (ROOT / "docs" / "ci.md").read_text(encoding="utf-8")
    for token in (
        "workflow_call",
        "requirements-path",
        "fail-on",
        'default: "vulnscout==',
        "--fail-on",
        "--sbom",
        "upload-artifact",
        "gh pr comment",
        "REQUIREMENTS_PATH",
        "continue-on-error: true",
        "actions/cache",
        "--no-llm",
    ):
        assert token in workflow
    assert "vulnscout-sbom.cdx.json" in docs
    assert "| `2` |" in docs
    assert 'echo "exit=$?"' in docs


def test_reusable_workflow_has_a_self_test_caller():
    caller = (
        ROOT / ".github" / "workflows" / "vulnscout-selftest.yml"
    ).read_text(encoding="utf-8")
    fixture = (ROOT / "tests" / "fixtures" / "sources" / "clean-requirements.txt").read_text(
        encoding="utf-8"
    )
    assert "workflow_dispatch" in caller
    assert "uses: ./.github/workflows/vulnscout-reusable.yml" in caller
    assert "requirements-path: tests/fixtures/sources/clean-requirements.txt" in caller
    assert "fail-on: high" in caller
    assert "vulnscout-source:" in caller
    assert "==" in fixture


def test_release_workflow_uses_trusted_publishing():
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    releasing = (ROOT / "RELEASING.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for token in (
        'tags:',
        '"v*"',
        "pypa/gh-action-pypi-publish@release/v1",
        "id-token: write",
        "environment: pypi",
        "twine check",
    ):
        assert token in workflow
    assert "pip install vulnscout" in readme
    assert "doanxem99" in releasing and "release.yml" in releasing and "pypi" in releasing


def test_dev_extra_includes_browser_test_dependency():
    import tomllib

    document = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dev = document["project"]["optional-dependencies"]["dev"]
    assert any(item.startswith("playwright") for item in dev)


def test_ci_workflow_runs_the_offline_suite():
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    lock = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    assert "actions/setup-python" in workflow
    assert "python -m pytest -q" in workflow
    assert 'python-version: ["3.12", "3.13", "3.14"]' in workflow
    assert "python -m ruff check src tests" in workflow
    assert "requirements.txt" in workflow
    assert "pytest==" in lock and "fastapi==" in lock and "ruff==" in lock


def test_hand_labelled_matching_cases_are_present():
    import json

    cases = json.loads((ROOT / "examples" / "matching_cases.json").read_text(encoding="utf-8"))
    assert len(cases) >= 10
    assert all({"package", "version", "expected_affected"} <= set(item) for item in cases)
    assert {item["expected_affected"] for item in cases} == {True, False}


def test_built_wheel_contains_dashboard(tmp_path: Path):
    import shutil
    import subprocess
    import sys
    import zipfile

    source = tmp_path / "source"
    source.mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        shutil.copy2(ROOT / name, source / name)
    shutil.copytree(ROOT / "src", source / "src")
    wheels = tmp_path / "wheels"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-build-isolation",
            "-w",
            str(wheels),
            str(source),
        ],
        check=True,
        capture_output=True,
    )
    wheel = next(wheels.glob("vulnscout-*.whl"))
    archive = zipfile.ZipFile(wheel)
    names = archive.namelist()
    assert "vulnscout/dashboard/static/index.html" in names
    assert "vulnscout/cli.py" in names
    assert any(name.endswith("/LICENSE") for name in names)
    entry_points = next(name for name in names if name.endswith("entry_points.txt"))
    assert "vulnscout = vulnscout.cli:main" in archive.read(entry_points).decode("utf-8")


def test_license_and_readme_screenshots_present():
    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "Version 2.0, January 2004" in license_text
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in ("dashboard-scan.png", "dashboard-triage.png", "dashboard-lockfile.png"):
        assert (ROOT / "docs" / "images" / name).is_file()
        assert name in readme
    assert "## License" in readme
