from vulnscout.models import Advisory, AffectedRange, Finding, Package
from vulnscout.ranking import rank_findings


def _mk(pkg: str, adv_id: str, kev: bool, cvss: float | None, fix: str | None) -> Finding:
    p = Package(pkg, "1.0.0", f"{pkg}==1.0.0")
    a = Advisory(adv_id, pkg, "s", "d", (), cvss, (AffectedRange("0", fix, None),), fix, ())
    return Finding(package=p, advisory=a, in_kev=kev)


def test_rank_order_kev_then_cvss_then_fix_then_name():
    f_low_kev = _mk("zlib", "GHSA-1", kev=True, cvss=5.0, fix=None)
    f_crit_fix = _mk("beta", "GHSA-2", kev=False, cvss=9.8, fix="1.0.1")
    f_crit_nofix = _mk("alpha", "GHSA-3", kev=False, cvss=9.8, fix=None)
    f_none_cvss = _mk("gamma", "GHSA-4", kev=False, cvss=None, fix="1.1.0")

    ranked = rank_findings([f_none_cvss, f_crit_nofix, f_low_kev, f_crit_fix])
    assert [f.advisory.id for f in ranked] == ["GHSA-1", "GHSA-2", "GHSA-3", "GHSA-4"]
    assert [f.rank for f in ranked] == [1, 2, 3, 4]
    assert ranked[0].reasons[0].startswith("In CISA KEV catalog")
    assert "CVSS 9.8 (critical)" in ranked[1].reasons
    assert "Fix available: 1.0.1" in ranked[1].reasons
    assert "No fixed version published" in ranked[2].reasons
    assert ranked[3].reasons[0] == "No severity published by the source"


def test_rank_handles_missing_cvss_and_ties_deterministically():
    a = _mk("zulu", "GHSA-9", kev=False, cvss=None, fix=None)
    b = _mk("alpha", "GHSA-8", kev=False, cvss=None, fix=None)
    first = rank_findings([a, b])
    second = rank_findings([b, a])
    assert [f.advisory.id for f in first] == ["GHSA-8", "GHSA-9"]
    assert [f.advisory.id for f in second] == ["GHSA-8", "GHSA-9"]


def test_qualitative_severity_counts_when_cvss_missing():
    a = _mk("pkg", "GHSA-1", kev=False, cvss=None, fix=None)
    a.advisory = Advisory(
        "GHSA-1", "pkg", "s", "d", (), None, (), None, (), severity_label="critical"
    )
    b = _mk("other", "GHSA-2", kev=False, cvss=7.0, fix=None)
    assert [f.advisory.id for f in rank_findings([b, a])] == ["GHSA-1", "GHSA-2"]


def test_rank_uses_epss_to_break_same_severity_and_reports_reason():
    def finding(name: str, advisory_id: str, epss: float | None, percentile: float | None):
        package = Package(name, "1.0.0", f"{name}==1.0.0")
        advisory = Advisory(
            advisory_id,
            name,
            "summary",
            "details",
            (),
            7.5,
            (),
            "1.0.1",
            (),
            epss_score=epss,
            epss_percentile=percentile,
        )
        return Finding(package=package, advisory=advisory)

    low = finding("low", "GHSA-LOW", 0.1, 0.8)
    high = finding("high", "GHSA-HIGH", 0.9, 0.99)
    missing = finding("missing", "GHSA-MISSING", None, None)

    ranked = rank_findings([low, high, missing])

    assert [item.advisory.id for item in ranked] == [
        "GHSA-HIGH",
        "GHSA-LOW",
        "GHSA-MISSING",
    ]
    assert any("EPSS 90.0%" in reason for reason in ranked[0].reasons)
    assert "EPSS unavailable" in ranked[2].reasons
