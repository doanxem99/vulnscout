import json
from pathlib import Path

from vulnscout.cli import main
from vulnscout.models import Package
from vulnscout.osv_store import OSVStore

FIXTURES = Path(__file__).parent / "fixtures"
PACKAGES = [
    Package("requests", "2.25.0", "requests==2.25.0"),
    Package("pyspark", "2.4.0", "pyspark==2.4.0"),
]


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "cli.db"
    store = OSVStore(db)
    store.init_db()
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    kev = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
    store.upsert_advisories_from_osv_batch(
        PACKAGES, {"results": [osv["results"][0], osv["results"][4]]}
    )
    store.upsert_kev_json(kev)
    return db


def test_cli_scan_json_without_llm(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\npyspark==2.4.0\nflask==3.0.0\n", encoding="utf-8")
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"]
    assert payload["findings"][0]["rank"] == 1
    assert payload["findings"][0]["in_kev"] is True
    assert payload["no_match"] == []
    assert payload["not_checked"] == ["flask 3.0.0 (not synced)"]
    assert "does not replace one" in payload["limits_notice"]


def test_cli_scan_human_output_shows_sources(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\n", encoding="utf-8")
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm"]) == 0
    out = capsys.readouterr().out
    assert "VulnScout:" in out
    assert "Source: https://osv.dev/vulnerability/" in out
    assert "Limits:" in out


def test_cli_reports_unresolved_unpinned_requirements(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("flask\n", encoding="utf-8")
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm"]) == 2
    err = capsys.readouterr().err
    assert "Source error" in err
    assert "flask" in err


def test_cli_scan_accepts_pyproject_and_reports_provenance(tmp_path: Path, capsys):
    db = _db(tmp_path)
    project = Path(__file__).parent / "fixtures" / "sources" / "pep621" / "pyproject.toml"
    assert main(["scan", "-r", str(project), "--db", str(db), "--no-llm", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    by_name = {p["name"]: p for p in payload["packages"]}
    assert by_name["requests"]["version"] == "2.25.0"
    assert by_name["requests"]["resolved_from"] is None
    assert by_name["anyio"]["resolved_from"] == "installed environment"


def test_cli_scan_installed_environment(tmp_path: Path, capsys):
    db = _db(tmp_path)
    assert main(["scan", "--installed", "--db", str(db), "--no-llm", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["packages"]
    assert all(p["resolved_from"] == "installed environment" for p in payload["packages"])
    assert any(p["name"] == "fastapi" for p in payload["packages"])


def test_cli_reports_skipped_entries(tmp_path: Path, monkeypatch, capsys):
    from vulnscout import cli
    from vulnscout.models import Package
    from vulnscout.sources import LoadedSource

    monkeypatch.setattr(
        cli,
        "load_dependencies",
        lambda path: LoadedSource(
            [Package("requests", "2.25.0", "requests==2.25.0")],
            "pyproject",
            path,
            ("local-lib (git dependency)",),
        ),
    )
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\n", encoding="utf-8")
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm"]) == 0
    err = capsys.readouterr().err
    assert "Not checked: local-lib (git dependency)" in err


def test_cli_gate_trips_and_writes_both_sboms(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\npyspark==2.4.0\n", encoding="utf-8")
    sbom = tmp_path / "bom.cdx.json"
    spdx = tmp_path / "bom.spdx"
    code = main(
        [
            "scan",
            "-r",
            str(req),
            "--db",
            str(db),
            "--no-llm",
            "--json",
            "--fail-on",
            "high",
            "--sbom",
            str(sbom),
            "--spdx",
            str(spdx),
        ]
    )
    assert code == 1
    captured = capsys.readouterr()
    assert "Gate: " in captured.err
    document = json.loads(sbom.read_text(encoding="utf-8"))
    assert document["bomFormat"] == "CycloneDX"
    assert {component["name"] for component in document["components"]} == {"requests", "pyspark"}
    assert document["vulnerabilities"]
    assert "SPDXVersion: SPDX-2.3" in spdx.read_text(encoding="utf-8")


def test_cli_gate_passes_below_threshold(tmp_path: Path):
    db = _db(tmp_path)
    store = OSVStore(db)
    store.init_db()
    store.upsert_advisories_from_osv_batch(
        [Package("flask", "3.0.0", "flask==3.0.0")], {"results": [{"vulns": []}]}
    )
    req = tmp_path / "requirements.txt"
    req.write_text("flask==3.0.0\n", encoding="utf-8")
    code = main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--fail-on", "any"])
    assert code == 0


def test_cli_gate_trips_on_unsynced_package(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("flask==3.0.0\n", encoding="utf-8")
    code = main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--fail-on", "any"])
    assert code == 1
    captured = capsys.readouterr()
    assert "Not checked: flask 3.0.0 (not synced)" in captured.err
    assert "Gate:" in captured.err


def test_cli_scan_json_reports_unsynced_not_no_match(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("flask==3.0.0\n", encoding="utf-8")
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["no_match"] == []
    assert payload["not_checked"] == ["flask 3.0.0 (not synced)"]


def test_cli_gate_reports_unknown_severity(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("pyspark==2.4.0\n", encoding="utf-8")
    code = main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--fail-on", "high"])
    assert code == 1
    err = capsys.readouterr().err
    assert "Gate:" in err
    assert "unknown severity" in err


def test_cli_gate_kev_matches_only_exploited(tmp_path: Path):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\n", encoding="utf-8")
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--fail-on", "kev"]) == 0
    req.write_text("pyspark==2.4.0\n", encoding="utf-8")
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--fail-on", "kev"]) == 1


def test_cli_broken_pipe_keeps_the_gate_result(tmp_path: Path, monkeypatch):
    import sys

    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("pyspark==2.4.0\n", encoding="utf-8")

    class ClosedPipe:
        def write(self, *_args):
            raise BrokenPipeError

        def flush(self):
            pass

    monkeypatch.setattr(sys, "stdout", ClosedPipe())
    assert (
        main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--fail-on", "kev"]) == 1
    )


def test_cli_configuration_error_exits_2(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VULNSCOUT_COMPRESSION", "9")
    assert main(["mode"]) == 2
    assert "Configuration error" in capsys.readouterr().err


def test_cli_database_error_exits_2(tmp_path: Path, monkeypatch, capsys):
    import sqlite3

    from vulnscout import cli

    def broken(self):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(cli.OSVStore, "init_db", broken)
    assert main(["scan", "--installed", "--db", str(tmp_path / "db.sqlite")]) == 2
    assert "Database error" in capsys.readouterr().err


def test_cli_unwritable_sbom_exits_2(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("flask==3.0.0\n", encoding="utf-8")
    missing = tmp_path / "missing-dir" / "bom.json"
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--sbom", str(missing)]) == 2
    assert "Cannot write SBOM" in capsys.readouterr().err


def test_cli_scan_writes_sarif_report(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("pyspark==2.4.0\n", encoding="utf-8")
    sarif = tmp_path / "results.sarif"
    code = main(
        [
            "scan",
            "-r",
            str(req),
            "--db",
            str(db),
            "--no-llm",
            "--fail-on",
            "high",
            "--sarif",
            str(sarif),
        ]
    )
    assert code == 1
    assert "SARIF written to" in capsys.readouterr().err
    document = json.loads(sarif.read_text(encoding="utf-8"))
    assert document["version"] == "2.1.0"
    results = document["runs"][0]["results"]
    assert results
    assert any(item["ruleId"] == "GHSA-4x9r-j582-cgr8" for item in results)
    first = results[0]
    assert first["properties"]["package"] == "pyspark"
    assert first["properties"]["version"] == "2.4.0"
    assert (
        first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == str(req)
    )


def test_cli_unwritable_sarif_exits_2(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("flask==3.0.0\n", encoding="utf-8")
    missing = tmp_path / "missing-dir" / "results.sarif"
    code = main(
        ["scan", "-r", str(req), "--db", str(db), "--no-llm", "--sarif", str(missing)]
    )
    assert code == 2
    assert "Cannot write SARIF" in capsys.readouterr().err


def test_cli_baseline_gates_only_new_findings(tmp_path: Path, capsys):
    db = _db(tmp_path)
    base_req = tmp_path / "base-requirements.txt"
    base_req.write_text("requests==2.25.0\n", encoding="utf-8")
    assert main(["scan", "-r", str(base_req), "--db", str(db), "--no-llm", "--json"]) == 0
    baseline = tmp_path / "baseline.json"
    baseline.write_text(capsys.readouterr().out, encoding="utf-8")

    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\npyspark==2.4.0\n", encoding="utf-8")
    code = main(
        [
            "scan",
            "-r",
            str(req),
            "--db",
            str(db),
            "--no-llm",
            "--fail-on",
            "kev",
            "--baseline",
            str(baseline),
            "--json",
        ]
    )

    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert any(
        finding["advisory"]["id"] == "GHSA-4x9r-j582-cgr8"
        for finding in payload["new_findings"]
    )
    assert any(
        finding["advisory"]["id"] == "GHSA-j8r2-6x86-q33q"
        for finding in payload["existing_findings"]
    )


def test_cli_baseline_existing_debt_passes_gate_and_prints_separately(
    tmp_path: Path, capsys
):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\npyspark==2.4.0\n", encoding="utf-8")
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--json"]) == 0
    baseline = tmp_path / "baseline.json"
    baseline.write_text(capsys.readouterr().out, encoding="utf-8")

    code = main(
        [
            "scan",
            "-r",
            str(req),
            "--db",
            str(db),
            "--no-llm",
            "--fail-on",
            "kev",
            "--baseline",
            str(baseline),
        ]
    )

    assert code == 0
    out = capsys.readouterr().out
    assert "Existing findings (baseline)" in out
    assert "GHSA-4x9r-j582-cgr8" in out


def test_cli_invalid_baseline_exits_2(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text("{bad", encoding="utf-8")

    code = main(
        [
            "scan",
            "-r",
            str(req),
            "--db",
            str(db),
            "--no-llm",
            "--baseline",
            str(baseline),
        ]
    )

    assert code == 2
    assert "Baseline error" in capsys.readouterr().err


def test_cli_scan_needs_a_source(tmp_path: Path, capsys):
    assert main(["scan", "--db", str(tmp_path / "x.db"), "--no-llm"]) == 2
    assert "Source error" in capsys.readouterr().err


def test_cli_ignore_file_relieves_gate_and_reports_json(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("pyspark==2.4.0\n", encoding="utf-8")
    ignore = tmp_path / ".vulnscout-ignore"
    ignore.write_text(
        json.dumps(
            {
                "ignores": [
                    {
                        "advisory": "GHSA-4x9r-j582-cgr8",
                        "package": "pyspark",
                        "reason": "Accepted risk",
                        "expires": "2999-12-31",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    code = main(
        [
            "scan",
            "-r",
            str(req),
            "--db",
            str(db),
            "--no-llm",
            "--fail-on",
            "kev",
            "--ignore",
            str(ignore),
            "--json",
        ]
    )

    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    active_ids = {finding["advisory"]["id"] for finding in payload["findings"]}
    assert "GHSA-4x9r-j582-cgr8" not in active_ids
    assert payload["ignored_findings"][0]["advisory"]["id"] == "GHSA-4x9r-j582-cgr8"
    assert payload["ignored_findings"][0]["ignore"]["reason"] == "Accepted risk"
    assert payload["ignored_findings"][0]["ignore"]["expires"] == "2999-12-31"


def test_cli_ignore_default_file_and_human_output(tmp_path: Path, monkeypatch, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("pyspark==2.4.0\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".vulnscout-ignore").write_text(
        json.dumps(
            {
                "ignores": [
                    {
                        "advisory": "GHSA-4x9r-j582-cgr8",
                        "reason": "Accepted risk",
                        "expires": "2999-12-31",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    code = main(["scan", "-r", str(req), "--db", str(db), "--no-llm", "--fail-on", "kev"])

    assert code == 0
    out = capsys.readouterr().out
    assert "Ignored findings: 1" in out
    assert "Reason: Accepted risk" in out
    assert "Expires: 2999-12-31" in out


def test_cli_expired_ignore_keeps_gate_tripped(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("pyspark==2.4.0\n", encoding="utf-8")
    ignore = tmp_path / "ignore.json"
    ignore.write_text(
        json.dumps(
            {
                "ignores": [
                    {
                        "advisory": "GHSA-4x9r-j582-cgr8",
                        "reason": "Expired risk",
                        "expires": "2000-01-01",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    code = main(
        [
            "scan",
            "-r",
            str(req),
            "--db",
            str(db),
            "--no-llm",
            "--fail-on",
            "kev",
            "--ignore",
            str(ignore),
            "--json",
        ]
    )

    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ignored_findings"] == []
    assert payload["findings"]


def test_cli_invalid_ignore_file_exits_2(tmp_path: Path, capsys):
    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("pyspark==2.4.0\n", encoding="utf-8")
    ignore = tmp_path / "ignore.json"
    ignore.write_text('{"ignores": [{"advisory": "GHSA-4x9r-j582-cgr8"}]}', encoding="utf-8")

    code = main(
        [
            "scan",
            "-r",
            str(req),
            "--db",
            str(db),
            "--no-llm",
            "--ignore",
            str(ignore),
        ]
    )

    assert code == 2
    assert "Ignore error" in capsys.readouterr().err


def test_prompts_are_ecosystem_neutral():
    from vulnscout.llm.prompts import _SYSTEM_EXPLAIN, _SYSTEM_QA

    assert "Python" not in _SYSTEM_EXPLAIN
    assert "Python" not in _SYSTEM_QA
    assert "software dependencies" in _SYSTEM_EXPLAIN


def test_cli_scan_npm_and_go_from_lockfiles(tmp_path: Path, capsys):
    import json as jsonlib

    db = tmp_path / "multi.db"
    store = OSVStore(db)
    store.init_db()
    data = jsonlib.loads(
        (Path(__file__).parent / "fixtures" / "sources" / "osv_npm_go.json").read_text(
            encoding="utf-8"
        )
    )
    from vulnscout.models import Package

    store.upsert_advisories_from_osv_batch(
        [
            Package("lodash", "4.17.20", "lodash@4.17.20", ecosystem="npm"),
            Package("golang.org/x/text", "v0.3.6", "x", ecosystem="Go"),
        ],
        data,
    )

    lock = Path(__file__).parent / "fixtures" / "sources" / "package-lock.v3.json"
    assert main(["scan", "-r", str(lock), "--db", str(db), "--no-llm", "--json"]) == 0
    captured = capsys.readouterr()
    payload = jsonlib.loads(captured.out)
    npm_findings = [f for f in payload["findings"] if f["ecosystem"] == "npm"]
    assert npm_findings
    assert npm_findings[0]["package"] == "lodash"
    assert "Not checked:" in captured.err

    go_sum = Path(__file__).parent / "fixtures" / "sources" / "go.sum"
    assert main(["scan", "-r", str(go_sum), "--db", str(db), "--no-llm", "--json"]) == 0
    go_payload = jsonlib.loads(capsys.readouterr().out)
    go_findings = [f for f in go_payload["findings"] if f["ecosystem"] == "Go"]
    assert go_findings
    assert go_findings[0]["package"] == "golang.org/x/text"


def test_cli_scans_cargo_lock_and_gemfile_lock(tmp_path: Path, capsys):
    db = tmp_path / "extra-cli.db"
    store = OSVStore(db)
    store.init_db()
    data = json.loads(
        (Path(__file__).parent / "fixtures" / "sources" / "osv_extra.json").read_text(
            encoding="utf-8"
        )
    )
    store.upsert_advisories_from_osv_batch(
        [
            Package("time", "0.1.44", "time@0.1.44", ecosystem="crates.io"),
            Package("rack", "2.2.3", "rack (2.2.3)", ecosystem="RubyGems"),
        ],
        data,
    )

    cargo = Path(__file__).parent / "fixtures" / "sources" / "Cargo.lock"
    assert main(["scan", "-r", str(cargo), "--db", str(db), "--no-llm", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert any(f["ecosystem"] == "crates.io" for f in payload["findings"])

    gems = Path(__file__).parent / "fixtures" / "sources" / "Gemfile.lock"
    assert main(["scan", "-r", str(gems), "--db", str(db), "--no-llm", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert any(f["ecosystem"] == "RubyGems" for f in payload["findings"])


def test_cli_scans_composer_lock(tmp_path: Path, capsys):
    db = tmp_path / "composer-cli.db"
    store = OSVStore(db)
    store.init_db()
    data = json.loads(
        (Path(__file__).parent / "fixtures" / "sources" / "osv_composer.json").read_text(
            encoding="utf-8"
        )
    )
    store.upsert_advisories_from_osv_batch(
        [
            Package(
                "guzzlehttp/guzzle",
                "7.4.0",
                "guzzlehttp/guzzle 7.4.0",
                ecosystem="Packagist",
            )
        ],
        data,
    )
    lock = Path(__file__).parent / "fixtures" / "sources" / "composer.lock"
    assert main(["scan", "-r", str(lock), "--db", str(db), "--no-llm", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert any(f["ecosystem"] == "Packagist" for f in payload["findings"])


def test_cli_sync_uses_bulk_ecosystems(tmp_path: Path, monkeypatch, capsys):
    from vulnscout import cli

    seen = {}

    def fake_sync(self, ecosystems, client=None):
        seen["ecosystems"] = ecosystems
        return 7

    def fail_querybatch(self, packages, client=None):
        raise AssertionError("sync_packages should not be used by CLI sync")

    monkeypatch.setattr(cli.OSVStore, "sync_ecosystems", fake_sync)
    monkeypatch.setattr(cli.OSVStore, "sync_packages", fail_querybatch)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\npyspark==2.4.0\n", encoding="utf-8")
    assert main(["sync", "-r", str(req), "--db", str(tmp_path / "bulk.db")]) == 0
    assert seen["ecosystems"] == ["PyPI"]
    out = capsys.readouterr().out
    assert "Synced 7 advisories" in out
    assert "1 ecosystem" in out


def test_cli_sync_requires_an_action(tmp_path: Path, capsys):
    assert main(["sync", "--db", str(tmp_path / "x.db")]) == 2
    assert "Nothing to do" in capsys.readouterr().err


def test_cli_sync_epss(tmp_path: Path, monkeypatch, capsys):
    from vulnscout import cli

    monkeypatch.setattr(cli.OSVStore, "sync_epss", lambda self, client=None: 3)
    assert main(["sync", "--epss", "--db", str(tmp_path / "epss.db")]) == 0
    assert "Synced 3 EPSS" in capsys.readouterr().out


def test_cli_scan_human_shows_epss(tmp_path: Path, capsys):
    import sqlite3

    db = _db(tmp_path)
    with sqlite3.connect(db) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO epss VALUES (?, ?, ?, ?)",
            ("CVE-2023-32681", 0.02974, 0.87981, "2026-12-21"),
        )
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\n", encoding="utf-8")
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm"]) == 0
    out = capsys.readouterr().out
    assert "EPSS: 3.0%" in out
    assert "percentile 88%" in out


def test_cli_reports_network_failure_without_traceback(tmp_path: Path, monkeypatch, capsys):
    import httpx

    from vulnscout import osv_store

    def boom(self, *_args, **_kwargs):
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(osv_store.OSVStore, "sync_kev", boom)
    assert main(["sync", "--kev", "--db", str(tmp_path / "net.db")]) == 2
    err = capsys.readouterr().err
    assert "Network error" in err
    assert "Traceback" not in err


def test_cli_survives_a_closed_pipe(tmp_path: Path, monkeypatch):
    import sys

    db = _db(tmp_path)
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\n", encoding="utf-8")

    class ClosedPipe:
        def write(self, *_args):
            raise BrokenPipeError

        def flush(self):
            pass

    monkeypatch.setattr(sys, "stdout", ClosedPipe())
    assert main(["scan", "-r", str(req), "--db", str(db), "--no-llm"]) == 0


def test_cli_bench_rejects_invalid_cases_file(tmp_path: Path, capsys):
    bad = tmp_path / "cases.json"
    bad.write_text('{"package": "requests"}', encoding="utf-8")
    assert main(["bench", "--db", str(_db(tmp_path)), "--cases", str(bad)]) == 2
    assert "Invalid --cases file" in capsys.readouterr().err


def test_cli_mode_show_and_online_guard(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["mode"]) == 0
    assert "Mode: local" in capsys.readouterr().out

    assert main(["mode", "online"]) == 2
    assert "DeepSeek" in capsys.readouterr().err
    assert not (tmp_path / ".env").exists()


def test_cli_mode_online_requires_and_records_opt_in(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    env = tmp_path / ".env"
    env.write_text("VULNSCOUT_MODE=local\nDEEPSEEK_API_KEY=sk-test\n", encoding="utf-8")
    assert main(["mode", "online", "--opt-in-deepseek"]) == 0
    text = env.read_text(encoding="utf-8")
    assert "VULNSCOUT_MODE=online" in text
    assert "VULNSCOUT_ONLINE_OPT_IN=1" in text
    assert "DeepSeek" in capsys.readouterr().out

    assert main(["mode", "local"]) == 0
    text = env.read_text(encoding="utf-8")
    assert "VULNSCOUT_MODE=local" in text
    assert "VULNSCOUT_ONLINE_OPT_IN=0" in text
