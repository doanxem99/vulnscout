"""Command line interface for VulnScout."""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx

from vulnscout import __version__
from vulnscout.baseline import BaselineError, load_baseline_file, partition_findings
from vulnscout.bench import run_benchmarks
from vulnscout.cache import ResponseCache
from vulnscout.config import Settings, load_settings, online_provider_label
from vulnscout.ignores import IgnoreError, load_ignore_file
from vulnscout.llm.client import LLMClient, LLMError, OnlineOptInRequiredError
from vulnscout.osv_store import OSVStore
from vulnscout.parsing import RequirementParseError
from vulnscout.pipeline import (
    GATE_LEVELS,
    LIMITS_NOTICE,
    ask_packages,
    explanation_dict,
    finding_dict,
    gate_failures,
    ignored_finding_dict,
    scan_packages,
)
from vulnscout.sarif import sarif_json
from vulnscout.sbom import cyclonedx_json, spdx_text
from vulnscout.sources import (
    LoadedSource,
    SourceError,
    load_dependencies,
    scan_installed,
)


def _online_notice(settings: Settings) -> str:
    return (
        "Online mode sends the question, package names and versions, and matched advisories to "
        f"the {online_provider_label(settings)} at {settings.online_base_url} for model calls; "
        "vulnscout sync downloads public OSV ecosystem archives without sending your dependency list."
    )


def _settings(db: str | None) -> Settings:
    settings = load_settings()
    return replace(settings, db_path=Path(db)) if db else settings


def _store(settings: Settings) -> OSVStore:
    store = OSVStore(settings.db_path)
    store.init_db()
    return store


def _source_from_args(args: argparse.Namespace) -> LoadedSource:
    if getattr(args, "installed", False):
        return LoadedSource(scan_installed(), "installed")
    if not getattr(args, "requirements", None):
        raise SourceError(
            "pass -r <dependency file> or --installed to choose what to scan"
        )
    return load_dependencies(Path(args.requirements))


def _warn_skipped(source: LoadedSource) -> None:
    for item in source.skipped:
        print(f"Not checked: {item}", file=sys.stderr)


def _cmd_sync(args: argparse.Namespace) -> int:
    settings = _settings(args.db)
    store = _store(settings)
    total = 0
    if args.requirements or getattr(args, "installed", False):
        source = _source_from_args(args)
        _warn_skipped(source)
        ecosystems = list(dict.fromkeys(p.ecosystem for p in source.packages))
        total = store.sync_ecosystems(ecosystems)
        print(
            f"Synced {total} advisories for {len(ecosystems)} ecosystem(s) "
            f"into {settings.db_path}"
        )
    if args.kev:
        count = store.sync_kev(url=settings.kev_url)
        print(f"Synced {count} CISA KEV entries into {settings.db_path}")
        if store.last_kev_source:
            print(f"KEV source: {store.last_kev_source}")
    if args.epss:
        count = store.sync_epss()
        print(f"Synced {count} EPSS scores into {settings.db_path}")
    if (
        not args.requirements
        and not args.kev
        and not args.epss
        and not getattr(args, "installed", False)
    ):
        print(
            "Nothing to do: pass -r <dependency file> and/or --kev/--epss, or --installed",
            file=sys.stderr,
        )
        return 2
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    settings = _settings(args.db)
    store = _store(settings)
    if args.compression is not None:
        settings = replace(settings, compression_level=args.compression)
    source = _source_from_args(args)
    _warn_skipped(source)
    ignore_path = Path(args.ignore) if args.ignore else Path(".vulnscout-ignore")
    ignore_rules = []
    if args.ignore or ignore_path.is_file():
        ignore_rules = load_ignore_file(ignore_path)
    result = scan_packages(
        source.packages,
        store,
        client=None if args.no_llm else LLMClient(settings),
        cache=None if args.no_llm else ResponseCache(settings.db_path),
        compression_level=settings.compression_level,
        explain=not args.no_llm,
        ignore_rules=ignore_rules,
    )
    for item in result.not_checked:
        print(f"Not checked: {item}", file=sys.stderr)
    if args.sbom:
        try:
            Path(args.sbom).write_text(
                json.dumps(cyclonedx_json(result, __version__), indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"Cannot write SBOM to {args.sbom}: {exc}", file=sys.stderr)
            return 2
        print(f"CycloneDX SBOM written to {args.sbom}", file=sys.stderr)
    if args.spdx:
        try:
            Path(args.spdx).write_text(spdx_text(result, __version__), encoding="utf-8")
        except OSError as exc:
            print(f"Cannot write SBOM to {args.spdx}: {exc}", file=sys.stderr)
            return 2
        print(f"SPDX SBOM written to {args.spdx}", file=sys.stderr)
    if args.sarif:
        source_label = str(args.requirements) if args.requirements else "installed environment"
        try:
            Path(args.sarif).write_text(
                json.dumps(sarif_json(result, __version__, source_label), indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"Cannot write SARIF to {args.sarif}: {exc}", file=sys.stderr)
            return 2
        print(f"SARIF written to {args.sarif}", file=sys.stderr)

    baseline = None
    if args.baseline:
        baseline = load_baseline_file(Path(args.baseline))
    if baseline is not None:
        new_findings, existing_findings = partition_findings(result.findings, baseline)
    else:
        new_findings, existing_findings = result.findings, []

    gate_status = 0
    if args.fail_on:
        failures = gate_failures(new_findings, args.fail_on)
        if failures:
            unknown = sum(
                1 for finding in failures if finding.advisory.severity == "unknown"
            )
            detail = (
                f" ({unknown} unknown severity)" if unknown else ""
            )
            label = "new finding(s)" if baseline is not None else "finding(s)"
            print(
                f"Gate: {len(failures)} {label} at or above '{args.fail_on}'{detail}",
                file=sys.stderr,
            )
            gate_status = 1
        if result.not_checked:
            print(
                f"Gate: {len(result.not_checked)} package(s) not synced",
                file=sys.stderr,
            )
            gate_status = 1
    args.gate_status = gate_status

    if args.json:
        def explanation_for(finding: Any) -> Any:
            index = finding.rank - 1
            return result.explanations[index] if 0 <= index < len(result.explanations) else None

        payload = {
            "packages": [
                {
                    "name": p.name,
                    "version": p.version,
                    "ecosystem": p.ecosystem,
                    "resolved_from": p.resolved_from,
                }
                for p in result.packages
            ],
            "no_match": result.no_match,
            "not_checked": list(source.skipped) + list(result.not_checked),
            "findings": [
                finding_dict(finding, explanation_for(finding))
                for finding in result.findings
            ],
            "ignored_findings": [ignored_finding_dict(item) for item in result.ignored_findings],
            "explanations": [explanation_dict(item) for item in result.explanations],
            "limits_notice": LIMITS_NOTICE,
        }
        if baseline is not None:
            payload["new_findings"] = [
                finding_dict(finding, explanation_for(finding))
                for finding in new_findings
            ]
            payload["existing_findings"] = [
                finding_dict(finding, explanation_for(finding))
                for finding in existing_findings
            ]
        print(json.dumps(payload, indent=2))
        return gate_status

    exploited = sum(1 for finding in result.findings if finding.in_kev)
    summary = (
        f"VulnScout: {len(result.packages)} packages, {len(result.findings)} findings, "
        f"{exploited} known exploited"
    )
    if result.ignored_findings:
        summary += f", {len(result.ignored_findings)} ignored"
    if baseline is not None:
        summary += f" ({len(new_findings)} new, {len(existing_findings)} existing)"
    print(summary)
    print()
    for finding in new_findings:
        stamps = [finding.advisory.severity.upper()]
        if finding.in_kev:
            stamps.append("KNOWN EXPLOITED")
        print(
            f"{finding.rank:02d}  {finding.package.name} {finding.package.version}  "
            f"{finding.advisory.id}  [{' / '.join(stamps)}]"
        )
        if finding.package.resolved_from:
            print(f"    Version source: {finding.package.resolved_from}")
        if finding.advisory.epss_score is not None:
            percentile = finding.advisory.epss_percentile or 0.0
            print(f"    EPSS: {finding.advisory.epss_score:.1%} (percentile {percentile:.0%})")
        print(f"    {finding.advisory.summary}")
        print(f"    Why: {'; '.join(finding.reasons)}")
        if result.explanations:
            explanation = result.explanations[finding.rank - 1]
            print(f"    {explanation.plain_explanation}")
            print(f"    Action: {explanation.recommended_action}")
            if explanation.refused:
                print("    Note: this is a deterministic fallback, not model prose.")
        else:
            print(
                "    Action: "
                + (
                    f"Upgrade to {finding.advisory.fixed_version} or later."
                    if finding.advisory.fixed_version
                    else "No fixed version published; mitigate or replace the package."
                )
            )
        source = f"https://osv.dev/vulnerability/{finding.advisory.id}"
        print(f"    Source: {source}")
        print()
    if baseline is not None and existing_findings:
        print(f"Existing findings (baseline): {len(existing_findings)}")
        for finding in existing_findings:
            stamps = ["EXISTING", finding.advisory.severity.upper()]
            if finding.in_kev:
                stamps.append("KNOWN EXPLOITED")
            print(
                f"{finding.rank:02d}  {finding.package.name} {finding.package.version}  "
                f"{finding.advisory.id}  [{' / '.join(stamps)}]"
            )
            print(f"    {finding.advisory.summary}")
            print(f"    Source: https://osv.dev/vulnerability/{finding.advisory.id}")
            print()
    if result.ignored_findings:
        print(f"Ignored findings: {len(result.ignored_findings)}")
        for item in result.ignored_findings:
            finding = item.finding
            stamps = ["IGNORED", finding.advisory.severity.upper()]
            print(
                f"{finding.rank:02d}  {finding.package.name} {finding.package.version}  "
                f"{finding.advisory.id}  [{' / '.join(stamps)}]"
            )
            print(f"    Reason: {item.rule.reason}")
            if item.rule.package:
                print(f"    Scope: {item.rule.package}")
            if item.rule.expires:
                print(f"    Expires: {item.rule.expires.isoformat()}")
            print()
    if result.no_match:
        seen = set()
        details = []
        for package in result.packages:
            if package.name in result.no_match and package.name not in seen:
                seen.add(package.name)
                suffix = f" [{package.resolved_from}]" if package.resolved_from else ""
                details.append(f"{package.name} {package.version}{suffix}")
        print(f"No published advisory matched: {', '.join(details)}")
        print("No match is not proof of safety.")
        print()
    print(f"Limits: {LIMITS_NOTICE}")
    return gate_status


def _cmd_ask(args: argparse.Namespace) -> int:
    settings = _settings(args.db)
    store = _store(settings)
    source = _source_from_args(args)
    _warn_skipped(source)
    answer = ask_packages(
        args.question,
        source.packages,
        store,
        LLMClient(settings),
        cache=ResponseCache(settings.db_path),
    )
    if args.json:
        print(
            json.dumps(
                {
                    "question": answer.question,
                    "answer": answer.answer,
                    "citations": list(answer.citations),
                    "matched_finding_ids": list(answer.matched_finding_ids),
                    "refused": answer.refused,
                },
                indent=2,
            )
        )
        return 0
    print(answer.answer)
    if answer.citations:
        print(f"Cited: {', '.join(answer.citations)}")
    if answer.refused:
        print("The answer could not be verified against the matched advisories.")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from vulnscout.api import create_app

    settings = load_settings()
    uvicorn.run(create_app(settings), host=args.host, port=args.port)
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    settings = _settings(args.db)
    store = _store(settings)
    matching_cases = None
    if args.cases:
        try:
            matching_cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))
            if not isinstance(matching_cases, list) or not all(
                {"package", "version", "expected_affected"} <= set(item)
                for item in matching_cases
            ):
                raise ValueError(
                    "expected a JSON list of {package, version, expected_affected} objects"
                )
        except (OSError, ValueError) as exc:
            print(f"Invalid --cases file: {exc}", file=sys.stderr)
            return 2
    local_client = LLMClient(replace(settings, mode="local"))
    online_client = (
        LLMClient(replace(settings, mode="online")) if settings.is_online else None
    )
    report = run_benchmarks(
        store,
        local_client,
        online_client=online_client,
        matching_cases=matching_cases,
    )
    print(json.dumps(report, indent=2))
    return 0


def _write_env(key: str, value: str) -> Path:
    path = Path(".env")
    lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
    pattern = re.compile(rf"^{re.escape(key)}=")
    replaced = False
    output = []
    for line in lines:
        if pattern.match(line):
            output.append(f"{key}={value}")
            replaced = True
        else:
            output.append(line)
    if not replaced:
        output.append(f"{key}={value}")
    path.write_text("\n".join(output) + "\n", encoding="utf-8")
    return path


def _cmd_mode(args: argparse.Namespace) -> int:
    if args.value is None:
        settings = load_settings()
        notice = _online_notice(settings)
        print(f"Mode: {settings.mode}")
        print(f"Online opt-in: {'yes' if settings.online_opt_in else 'no'}")
        print(f"Local model: {settings.local_model} at {settings.local_base_url}")
        print(f"Online model: {settings.online_model} at {settings.online_base_url}")
        print(
            "Online mode is off by default. " + notice
            if settings.mode == "local"
            else notice
        )
        return 0
    if args.value == "online" and not args.opt_in_deepseek:
        print(_online_notice(load_settings()), file=sys.stderr)
        print(
            "Refusing to enable online mode without --opt-in-deepseek.", file=sys.stderr
        )
        return 2
    path = _write_env("VULNSCOUT_MODE", args.value)
    if args.value == "online":
        _write_env("VULNSCOUT_ONLINE_OPT_IN", "1")
        print(_online_notice(load_settings()))
    else:
        _write_env("VULNSCOUT_ONLINE_OPT_IN", "0")
        print("Mode set to local: matching and explanations stay on this machine.")
    print(f"Updated {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnscout",
        description="Turn a dependency vulnerability scan into a ranked, source-cited action list.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sync = sub.add_parser("sync", help="Download OSV advisories and the CISA KEV list.")
    sync.add_argument(
        "-r",
        "--requirements",
        help=(
            "requirements.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock, "
            "package-lock.json, yarn.lock, pnpm-lock.yaml, go.sum, Cargo.lock, "
            "Gemfile.lock or composer.lock"
        ),
    )
    sync.add_argument(
        "--installed", action="store_true", help="sync packages installed in this environment"
    )
    sync.add_argument("--kev", action="store_true", help="also download the CISA KEV list")
    sync.add_argument("--epss", action="store_true", help="download EPSS scores for stored CVEs")
    sync.add_argument("--db", help="SQLite database path")
    sync.set_defaults(func=_cmd_sync)

    scan = sub.add_parser("scan", help="Scan a dependency source and rank findings.")
    scan.add_argument(
        "-r",
        "--requirements",
        help=(
            "requirements.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock, "
            "package-lock.json, yarn.lock, pnpm-lock.yaml, go.sum, Cargo.lock, "
            "Gemfile.lock or composer.lock"
        ),
    )
    scan.add_argument(
        "--installed", action="store_true", help="scan packages installed in this environment"
    )
    scan.add_argument("--db", help="SQLite database path")
    scan.add_argument("--json", action="store_true", help="print JSON")
    scan.add_argument("--no-llm", action="store_true", help="skip explanations")
    scan.add_argument("--compression", type=int, choices=(0, 1, 2), default=None)
    scan.add_argument(
        "--fail-on",
        choices=GATE_LEVELS,
        help="exit 1 when a finding meets this level (kev, critical, high, medium, any)",
    )
    scan.add_argument("--sbom", help="write a CycloneDX 1.5 JSON SBOM to this path")
    scan.add_argument("--spdx", help="write an SPDX 2.3 tag-value SBOM to this path")
    scan.add_argument("--sarif", help="write a SARIF 2.1.0 report to this path")
    scan.add_argument(
        "--baseline",
        help="previous scan --json report; gate only findings not present in it",
    )
    scan.add_argument(
        "--ignore",
        help="JSON ignore file path (default: .vulnscout-ignore if present)",
    )
    scan.set_defaults(func=_cmd_scan)

    ask = sub.add_parser("ask", help="Ask a follow-up question about scan findings.")
    ask.add_argument(
        "-r",
        "--requirements",
        help=(
            "requirements.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock, "
            "package-lock.json, yarn.lock, pnpm-lock.yaml, go.sum, Cargo.lock, "
            "Gemfile.lock or composer.lock"
        ),
    )
    ask.add_argument(
        "--installed", action="store_true", help="ask about packages installed in this environment"
    )
    ask.add_argument("-q", "--question", required=True)
    ask.add_argument("--db", help="SQLite database path")
    ask.add_argument("--json", action="store_true")
    ask.set_defaults(func=_cmd_ask)

    serve = sub.add_parser("serve", help="Run the FastAPI server and dashboard.")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.set_defaults(func=_cmd_serve)

    bench = sub.add_parser("bench", help="Run the self-measurement harness.")
    bench.add_argument("--db", help="SQLite database path")
    bench.add_argument(
        "--cases",
        help="JSON file of hand-labelled {package, version, expected_affected} cases",
    )
    bench.set_defaults(func=_cmd_bench)

    mode = sub.add_parser("mode", help="Show or change the model mode.")
    mode.add_argument("value", nargs="?", choices=("local", "online"))
    mode.add_argument(
        "--opt-in-deepseek",
        action="store_true",
        help="confirm that matched advisories are sent to the DeepSeek API",
    )
    mode.set_defaults(func=_cmd_mode)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except RequirementParseError as exc:
        print(f"Requirement error: {exc}", file=sys.stderr)
        return 2
    except SourceError as exc:
        print(f"Source error: {exc}", file=sys.stderr)
        return 2
    except LLMError as exc:
        print(f"Model error: {exc}", file=sys.stderr)
        return 2
    except OnlineOptInRequiredError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except IgnoreError as exc:
        print(f"Ignore error: {exc}", file=sys.stderr)
        return 2
    except BaselineError as exc:
        print(f"Baseline error: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    except sqlite3.Error as exc:
        print(f"Database error: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"File not found: {exc}", file=sys.stderr)
        return 2
    except httpx.HTTPError as exc:
        print(f"Network error while syncing: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        # A closed pipe (for example `vulnscout scan | head`) is not an error.
        closer = getattr(sys.stdout, "close", None)
        if closer is not None:
            try:
                closer()
            except OSError:
                pass
        return getattr(args, "gate_status", 0)


if __name__ == "__main__":
    raise SystemExit(main())
