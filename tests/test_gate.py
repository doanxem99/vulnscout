import pytest

from vulnscout.models import Advisory, AffectedRange, Finding, Package
from vulnscout.pipeline import GATE_LEVELS, gate_failures


def make(rank: int, severity: str, kev: bool = False) -> Finding:
    package = Package("pkg", "1.0", "pkg==1.0")
    scores = {"critical": 9.8, "high": 8.0, "medium": 5.5, "low": 2.0, "unknown": None}
    advisory = Advisory(
        f"GHSA-{rank}",
        "pkg",
        "summary",
        "details",
        (),
        scores[severity],
        (AffectedRange("0", "2.0"),),
        "2.0",
    )
    return Finding(package=package, advisory=advisory, in_kev=kev, rank=rank)


def test_gate_levels_are_declared():
    assert GATE_LEVELS == ("kev", "critical", "high", "medium", "any")


def test_gate_kev_only_counts_known_exploited():
    findings = [make(1, "low", kev=True), make(2, "critical", kev=False)]
    assert [f.rank for f in gate_failures(findings, "kev")] == [1]


def test_gate_severity_thresholds_include_higher_bands():
    findings = [make(1, "critical"), make(2, "high"), make(3, "medium"), make(4, "low")]
    assert [f.rank for f in gate_failures(findings, "critical")] == [1]
    assert [f.rank for f in gate_failures(findings, "high")] == [1, 2]
    assert [f.rank for f in gate_failures(findings, "medium")] == [1, 2, 3]
    assert [f.rank for f in gate_failures(findings, "any")] == [1, 2, 3, 4]


def test_gate_trips_on_unknown_severity_and_still_ignores_low():
    for level in ("medium", "high", "critical", "any"):
        assert [f.rank for f in gate_failures([make(1, "unknown")], level)] == [1]
    assert gate_failures([make(1, "low")], "medium") == []


def test_gate_empty_and_unknown_level():
    assert gate_failures([], "high") == []
    with pytest.raises(ValueError, match="unknown gate level"):
        gate_failures([], "severe")
