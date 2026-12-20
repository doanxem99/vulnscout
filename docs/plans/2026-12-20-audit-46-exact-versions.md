# Issue #46: Advisories with exact versions but no usable range are dropped

**Goal:** Store `affected[].versions` and match exact versions when an OSV advisory has no usable ECOSYSTEM/SEMVER range.

## Files

- `src/vulnscout/models.py`: add `Advisory.affected_versions: tuple[str, ...] = ()` at end of dataclass.
- `src/vulnscout/osv_store.py`: collect matching affected versions in `advisory_from_osv`; keep advisories in `get_advisories_for_packages` when either ranges or versions exist.
- `src/vulnscout/matching.py`: in `match_packages`, use range matching when ranges exist, else exact version membership in `affected_versions`.

## Test (red first)

`tests/test_matching.py::test_exact_versions_with_git_only_range_match`: synthetic OSV record for PyPI `demo` with `versions: ["1.0.0"]` and only a `GIT` range; scan `demo==1.0.0` yields a finding for `AUDIT-EXACT-1` with no fix, while `demo==2.0.0` yields none.

## Verification

Targeted red then green; full `pytest -q`.
