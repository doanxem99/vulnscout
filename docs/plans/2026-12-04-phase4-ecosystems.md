# Phase 4 plan: multi-ecosystem support (npm and Go)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `package-lock.json` (npm v1, v2, v3) and `go.sum` (Go modules) scanning, OSV matching, explanations, CI gating, and SBOM export alongside existing Python support.

**Architecture:** `Package` carries an `ecosystem` field (`"PyPI"`, `"npm"`, `"Go"`). `normalize_name(name, ecosystem)` handles per-ecosystem naming rules, `OSVStore` indexes advisories by `(ecosystem, package_name, advisory_id)` with in-place SQLite migration, and `matching` dispatches between `packaging.version` for PyPI and a strict SemVer comparator for npm and Go.

**Tech Stack:** Python 3.12 standard library (`json`, `re`, `sqlite3`, `urllib.parse`), `packaging`, `pytest`.

**Spec:** `PRODUCT.md`, `docs/plans/2026-11-30-phase2-sources.md`, `docs/plans/2026-12-01-phase3-ci-gate.md`

## Global Constraints

- Only add `ecosystem: str = "PyPI"` to `Package` and `normalize_name(name, ecosystem)`: `"PyPI"` uses `packaging.utils.canonicalize_name`, `"npm"` lowercases (`name.strip().lower()`), `"Go"` strips whitespace and preserves case.
- SQLite `package_index` primary key is `(ecosystem, package_name, advisory_id)`; `init_db` migrates existing 2-column tables by renaming, copying with `'PyPI'`, and dropping.
- PyPI version comparisons keep `packaging.version.Version`; npm and Go use a dedicated SemVer comparator (major.minor.patch, prerelease precedence per SemVer 2.0.0, build metadata ignored, leading `v` stripped for Go, pseudo-versions handled by prerelease rules; invalid versions never match).
- Unsupported lockfile entries (npm `link: true`, workspace root `""`, missing versions, non-SemVer Go versions) are appended to `LoadedSource.skipped` and reported via `Not checked: ...`, never dropped silently.
- API (`api.py`) and dashboard remain Python-text-only in Phase 4.
- Code blocks in this plan stay under 20 lines.
- Bump version to `0.4.0` in `src/vulnscout/__init__.py` and `pyproject.toml` in the final task.

## Review Focus

1. Scoped npm packages inside nested `node_modules` (e.g. `node_modules/a/node_modules/@scope/pkg`): parser must extract `@scope/pkg` after the last `node_modules/` segment.
2. Go module paths with uppercase letters (e.g. `github.com/BurntSushi/toml`): `normalize_name` and `OSVStore` must preserve case for `Go` while lowercasing `npm` and canonicalizing `PyPI`.
3. Go pseudo-versions (`v0.0.0-20231012003039-104605ab7028`) and `+incompatible` suffix (`v2.4.0+incompatible`): SemVer comparator must strip leading `v`, ignore `+incompatible` build metadata, and compare numeric vs alphanumeric prerelease identifiers per SemVer 2.0.0.
4. Pre-existing 0.3.0 SQLite DB without `ecosystem` column in `package_index`: `OSVStore.init_db()` must migrate existing rows to `ecosystem = 'PyPI'` without losing indexed advisories.
5. Scoped npm and Go module SBOM purls (`@babel/core`, `golang.org/x/text`): `_purl` must emit `pkg:npm/%40babel/core@7.24.0` and `pkg:golang/golang.org/x/text@v0.14.0` (preserving `/` in module/scoped paths while percent-encoding `@` in npm scope).

---

### Task 1: Ecosystem model, name normalization, and SemVer comparator

**Goal:** Add `ecosystem` and `normalize_name` to `models.py`, and add a SemVer comparator and ecosystem-aware version matching to `matching.py`.

**Files:**
- Modify: `src/vulnscout/models.py`
- Modify: `src/vulnscout/matching.py`
- Test: `tests/test_matching.py`

**Interfaces:**
- Produces:
  - `Package.ecosystem: str = "PyPI"` in `src/vulnscout/models.py`
  - `normalize_name(name: str, ecosystem: str = "PyPI") -> str` in `src/vulnscout/models.py`
  - `parse_semver(version_str: str, allow_v_prefix: bool = False) -> tuple[int, int, int, tuple[int | str, ...]] | None` in `src/vulnscout/matching.py`
  - `is_version_affected(version_str: str, ranges: tuple[AffectedRange, ...], ecosystem: str = "PyPI") -> bool` in `src/vulnscout/matching.py`
  - `fixed_version_for(version: str, ranges: tuple[AffectedRange, ...], fallback: str | None = None, ecosystem: str = "PyPI") -> str | None` in `src/vulnscout/matching.py`

- [ ] **Step 1: Write failing tests in `tests/test_matching.py`**

```python
from vulnscout.matching import fixed_version_for, is_version_affected, parse_semver
from vulnscout.models import AffectedRange, Package, normalize_name

def test_normalize_name_per_ecosystem():
    assert normalize_name("Flask_Cors", "PyPI") == "flask-cors"
    assert normalize_name("@Babel/Core", "npm") == "@babel/core"
    assert normalize_name("github.com/BurntSushi/toml", "Go") == "github.com/BurntSushi/toml"

def test_semver_matching_npm_and_go():
    npm_range = (AffectedRange(introduced="0", fixed="4.17.21"),)
    assert is_version_affected("4.17.15", npm_range, ecosystem="npm") is True
    assert is_version_affected("4.17.21-rc.1", npm_range, ecosystem="npm") is True
    assert is_version_affected("4.17.21", npm_range, ecosystem="npm") is False
    go_range = (AffectedRange(introduced="0", fixed="0.3.8"),)
    assert is_version_affected("v0.3.7", go_range, ecosystem="Go") is True
    assert is_version_affected("v0.0.0-20200101000000-abcdef", go_range, ecosystem="Go") is True
    assert is_version_affected("v2.4.0+incompatible", go_range, ecosystem="Go") is False
    assert is_version_affected("not-a-semver", go_range, ecosystem="Go") is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_matching.py -k "normalize_name or semver" -v`
Expected: FAIL with `ImportError: cannot import name 'parse_semver'`

- [ ] **Step 3: Implement `normalize_name` in `src/vulnscout/models.py` and SemVer comparison in `src/vulnscout/matching.py`**

In `src/vulnscout/models.py`, add `ecosystem: str = "PyPI"` to `Package` and define `normalize_name(name: str, ecosystem: str = "PyPI") -> str`:
- `"PyPI"`: `canonicalize_name(name)`
- `"npm"`: `name.strip().lower()`
- `"Go"`: `name.strip()`

In `src/vulnscout/matching.py`, implement `parse_semver` and `_semver_key`:
```python
_SEMVER_RE = re.compile(
    r"^(?P<maj>0|[1-9]\d*)\.(?P<min>0|[1-9]\d*)\.(?P<pat>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
```
For `"Go"`, strip one leading `"v"` before regex matching. Compare `(maj, min, pat)` first; a release with no prerelease sorts higher than one with a prerelease; compare prerelease dot-separated tokens left-to-right where all-digit tokens sort as integers below string tokens. Update `is_version_affected`, `fixed_version_for`, `_dedupe_key`, and `match_packages` to thread `ecosystem` and include `finding.package.ecosystem` in `_dedupe_key`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_matching.py -q`
Expected: PASS

**Acceptance criteria:** `Package` defaults `ecosystem="PyPI"`, `normalize_name` handles PyPI/npm/Go, SemVer comparison handles prereleases, pseudo-versions, `+incompatible` build tags, and rejects invalid versions.

---

### Task 2: SQLite `package_index` migration and multi-ecosystem OSV store

**Goal:** Migrate `package_index` to `(ecosystem, package_name, advisory_id)`, filter OSV `affected[]` by ecosystem, and send each package's ecosystem in OSV batch queries.

**Files:**
- Modify: `src/vulnscout/osv_store.py`
- Modify: `src/vulnscout/matching.py`
- Create: `tests/fixtures/osv/querybatch_multi.json`
- Test: `tests/test_osv_store.py`

**Interfaces:**
- Consumes: `Package.ecosystem`, `normalize_name`, `_lowest_fixed`
- Produces:
  - `advisory_from_osv(raw: dict, package_name: str, ecosystem: str = "PyPI") -> Advisory`
  - `OSVStore.get_advisories_for_package(package_name: str, ecosystem: str = "PyPI") -> list[Advisory]`
  - `OSVStore.init_db() -> None` (migrates legacy 2-column `package_index` to 3-column `(ecosystem, package_name, advisory_id)`)

- [ ] **Step 1: Create `tests/fixtures/osv/querybatch_multi.json` and write failing tests in `tests/test_osv_store.py`**

Create `tests/fixtures/osv/querybatch_multi.json` with two results: `GHSA-jf85-cpcp-j695` for npm `lodash` (introduced `"0"`, fixed `"4.17.21"`, CVSS 3.1 score) and `GO-2022-1059` for Go `golang.org/x/text` (introduced `"0"`, fixed `"0.3.8"`).

Add tests in `tests/test_osv_store.py`:
```python
def test_init_db_migrates_legacy_package_index(tmp_path):
    db = tmp_path / "legacy.sqlite"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE package_index (package_name TEXT NOT NULL, advisory_id TEXT NOT NULL, PRIMARY KEY (package_name, advisory_id))")
        conn.execute("INSERT INTO package_index VALUES ('flask', 'PYSEC-2023-62')")
    store = OSVStore(db)
    store.init_db()
    with sqlite3.connect(db) as conn:
        rows = conn.execute("SELECT ecosystem, package_name, advisory_id FROM package_index").fetchall()
    assert rows == [("PyPI", "flask", "PYSEC-2023-62")]
```
Also test `upsert_advisories_from_osv_batch` and `get_advisories_for_package` with `Package("lodash", "4.17.15", "lodash@4.17.15", ecosystem="npm")` and `Package("golang.org/x/text", "v0.3.7", "golang.org/x/text v0.3.7", ecosystem="Go")` using `querybatch_multi.json`.

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_osv_store.py -k "migrates_legacy or multi" -v`
Expected: FAIL (`package_index` has 2 columns and `get_advisories_for_package` lacks `ecosystem`)

- [ ] **Step 3: Update `src/vulnscout/osv_store.py` and `src/vulnscout/matching.py`**

In `OSVStore.init_db()`, check `PRAGMA table_info(package_index)`. If `package_index` exists and `"ecosystem"` is not in its column names:
```sql
ALTER TABLE package_index RENAME TO package_index_old;
CREATE TABLE package_index (
    ecosystem TEXT NOT NULL DEFAULT 'PyPI',
    package_name TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    PRIMARY KEY (ecosystem, package_name, advisory_id)
);
INSERT INTO package_index (ecosystem, package_name, advisory_id)
SELECT 'PyPI', package_name, advisory_id FROM package_index_old;
DROP TABLE package_index_old;
```
Update `advisory_from_osv(raw, package_name, ecosystem="PyPI")` to check `pkg.get("ecosystem") == ecosystem` and `normalize_name(pkg.get("name", ""), ecosystem) == normalize_name(package_name, ecosystem)`. Update `_indexed_ids`, `upsert_advisories_from_osv_batch`, `sync_packages`, `_reconcile_stale`, and `get_advisories_for_package` to key by `(package.ecosystem, normalize_name(package.name, package.ecosystem))`. In `matching.py`, call `store.get_advisories_for_package(package.name, package.ecosystem)`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `pytest tests/test_osv_store.py tests/test_matching.py -q`
Expected: PASS

**Acceptance criteria:** Existing 0.3.0 databases migrate cleanly to 3-column `package_index`, OSV queries send each package's `ecosystem`, and Go case-sensitive module paths match stored advisories.

---

### Task 3: Parse npm `package-lock.json` (v1, v2, v3)

**Goal:** Parse npm `package-lock.json` (`packages` map for v2/v3 and recursive `dependencies` map for v1) into `Package(..., ecosystem="npm")`, reporting `link` entries, workspace roots, and missing/invalid SemVer versions in `skipped`.

**Files:**
- Modify: `src/vulnscout/sources.py`
- Create: `tests/fixtures/sources/package-lock.v3.json`
- Create: `tests/fixtures/sources/package-lock.v1.json`
- Test: `tests/test_sources.py`

**Interfaces:**
- Consumes: `Package`, `normalize_name`, `parse_semver`
- Produces: `_load_package_lock(path: Path) -> tuple[list[Package], list[str]]` registered under `"package-lock.json": ("package-lock.json", _load_package_lock)` in `load_dependencies`

- [ ] **Step 1: Create fixtures and write failing tests in `tests/test_sources.py`**

Create `tests/fixtures/sources/package-lock.v3.json` containing:
- root `""` entry (workspace root)
- `"node_modules/lodash"`: `{"version": "4.17.15"}`
- `"node_modules/a/node_modules/@babel/core"`: `{"version": "7.24.0"}`
- `"node_modules/local-pkg"`: `{"link": true, "resolved": "packages/local-pkg"}`
- `"packages/local-pkg"`: `{"name": "local-pkg", "version": "1.0.0"}` (workspace definition outside `node_modules/`)

Create `tests/fixtures/sources/package-lock.v1.json` with nested `dependencies` containing `lodash` (`4.17.15`), nested `minimist` (`1.2.5`), and a `"file:../local"` unpinned/non-semver entry.

Write tests in `tests/test_sources.py`:
```python
def test_load_package_lock_v3_and_v1():
    v3 = load_dependencies(FIXTURES / "package-lock.v3.json")
    assert v3.kind == "package-lock.json"
    assert [(p.name, p.version, p.ecosystem) for p in v3.packages] == [
        ("lodash", "4.17.15", "npm"),
        ("@babel/core", "7.24.0", "npm"),
    ]
    assert any("local-pkg" in s for s in v3.skipped)
    v1 = load_dependencies(FIXTURES / "package-lock.v1.json")
    assert ("lodash", "4.17.15", "npm") in [(p.name, p.version, p.ecosystem) for p in v1.packages]
    assert ("minimist", "1.2.5", "npm") in [(p.name, p.version, p.ecosystem) for p in v1.packages]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_sources.py -k package_lock -v`
Expected: FAIL (falls back to requirements parser and raises `RequirementParseError`)

- [ ] **Step 3: Implement `_load_package_lock` in `src/vulnscout/sources.py`**

In `src/vulnscout/sources.py`:
- Update `_dedupe` to key by `(package.ecosystem, package.name, package.version)`.
- Implement `_load_package_lock(path: Path) -> tuple[list[Package], list[str]]`:
  - If `"packages"` is a `dict` in the JSON document:
    - Skip key `""` silently (it is the project root metadata, unless it has no `node_modules/` prefix; for non-empty keys without `"node_modules/"` or with `entry.get("link") is True`, append `f"{label} ({path}: linked or workspace package)"` to `skipped`).
    - Extract package name as `entry.get("name") or key.rsplit("node_modules/", 1)[-1]`.
    - Validate version with `parse_semver(version)`; if missing or None, append `f"{name} ({path}: missing or non-SemVer version {version!r})"` to `skipped`.
    - Otherwise append `Package(normalize_name(name, "npm"), version, f"{name}@{version}", ecosystem="npm")`.
  - Else if `"dependencies"` is a `dict` (v1 format), walk `(name, entry)` recursively through `entry.get("dependencies")`, validating SemVer and recording skipped entries when `version` is missing or not SemVer (e.g. `file:`/`git+`).

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_sources.py -k package_lock -v`
Expected: PASS

**Acceptance criteria:** `package-lock.json` v1, v2, and v3 parse into `ecosystem="npm"` packages, scoped packages under nested `node_modules/` keep their `@scope/name`, and workspace/link/non-SemVer entries appear in `skipped`.

---

### Task 4: Parse Go `go.sum`

**Goal:** Parse `go.sum` module path and version lines into `Package(..., ecosystem="Go")`, deduplicating `/go.mod` checksum lines and reporting invalid non-SemVer lines in `skipped`.

**Files:**
- Modify: `src/vulnscout/sources.py`
- Create: `tests/fixtures/sources/go.sum`
- Test: `tests/test_sources.py`

**Interfaces:**
- Consumes: `Package`, `normalize_name`, `parse_semver`
- Produces: `_load_go_sum(path: Path) -> tuple[list[Package], list[str]]` registered under `"go.sum": ("go.sum", _load_go_sum)` in `load_dependencies`

- [ ] **Step 1: Create `tests/fixtures/sources/go.sum` and write failing tests in `tests/test_sources.py`**

Create `tests/fixtures/sources/go.sum` with:
```text
github.com/BurntSushi/toml v1.3.2 h1:o7IhLm0Msx3BaB+n3Ag7L8iawinan/77+h/7+I2B5hk=
github.com/BurntSushi/toml v1.3.2/go.mod h1:CxXYINrC8qIiEnFrOxCa7Jy5BFHlXnUU2pbicEuybxQ=
golang.org/x/text v0.3.7 h1:zypwCQHv/SG+17/Um+L/ce1rK2C+7bC6qr6+vV3f+wA=
golang.org/x/text v0.3.7/go.mod h1:u+2+/6+7v6r+6v+6v+6v+6v+6v+6v+6v+6v+6v+6v+4=
golang.org/x/crypto v0.0.0-20231012003039-104605ab7028 h1:abc=
example.com/bad vnotsemver h1:xyz=
```

Add test in `tests/test_sources.py`:
```python
def test_load_go_sum():
    loaded = load_dependencies(FIXTURES / "go.sum")
    assert loaded.kind == "go.sum"
    assert [(p.name, p.version, p.ecosystem) for p in loaded.packages] == [
        ("github.com/BurntSushi/toml", "v1.3.2", "Go"),
        ("golang.org/x/text", "v0.3.7", "Go"),
        ("golang.org/x/crypto", "v0.0.0-20231012003039-104605ab7028", "Go"),
    ]
    assert len(loaded.skipped) == 1
    assert "example.com/bad" in loaded.skipped[0]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_sources.py -k go_sum -v`
Expected: FAIL (falls back to requirements parser)

- [ ] **Step 3: Implement `_load_go_sum` in `src/vulnscout/sources.py`**

Split non-empty lines on whitespace (`parts = line.split()`). If `len(parts) < 2`, record in `skipped`. Strip trailing `"/go.mod"` from `parts[1]`. Validate with `parse_semver(version, allow_v_prefix=True)`: if invalid, record `f"{module} ({path}: non-SemVer version {version!r})"` in `skipped` (deduping identical skipped messages when both `vX` and `vX/go.mod` appear). Otherwise emit `Package(normalize_name(module, "Go"), version, f"{module} {version}", ecosystem="Go")` and return `_dedupe(packages), skipped`.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_sources.py -k go_sum -v`
Expected: PASS

**Acceptance criteria:** `go.sum` yields one `Package` per `(module, version)`, skips `/go.mod` duplicates without double-counting, preserves module path case, accepts pseudo-versions and `+incompatible`, and reports non-SemVer versions in `skipped`.

---

### Task 5: Multi-ecosystem SBOM purls (CycloneDX and SPDX)

**Goal:** Emit `pkg:pypi/...`, `pkg:npm/...`, and `pkg:golang/...` purls with proper percent-encoding in CycloneDX 1.5 JSON and SPDX 2.3 tag-value exports.

**Files:**
- Modify: `src/vulnscout/sbom.py`
- Test: `tests/test_sbom.py`

**Interfaces:**
- Consumes: `Package.ecosystem`
- Produces: `_purl(package: Package) -> str` emitting `pkg:pypi/<name>@<version>`, `pkg:npm/<name>@<version>`, or `pkg:golang/<module>@<version>`

- [ ] **Step 1: Write failing tests in `tests/test_sbom.py`**

```python
from vulnscout.models import Package
from vulnscout.pipeline import ScanResult
from vulnscout.sbom import cyclonedx_json, spdx_text

def test_sbom_purls_for_npm_and_go():
    packages = [
        Package("@babel/core", "7.24.0", "@babel/core@7.24.0", ecosystem="npm"),
        Package("golang.org/x/text", "v0.3.7", "golang.org/x/text v0.3.7", ecosystem="Go"),
    ]
    result = ScanResult(packages=packages, findings=[], explanations=[], no_match=[p.name for p in packages])
    cdx = cyclonedx_json(result, "0.4.0")
    purls = [c["purl"] for c in cdx["components"]]
    assert "pkg:npm/%40babel/core@7.24.0" in purls
    assert "pkg:golang/golang.org/x/text@v0.3.7" in purls
    spdx = spdx_text(result, "0.4.0")
    assert "ExternalRef: PACKAGE-MANAGER purl pkg:npm/%40babel/core@7.24.0" in spdx
    assert "ExternalRef: PACKAGE-MANAGER purl pkg:golang/golang.org/x/text@v0.3.7" in spdx
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_sbom.py -k npm_and_go -v`
Expected: FAIL (`pkg:pypi/%40babel%2Fcore@7.24.0` emitted instead of `pkg:npm/...`)

- [ ] **Step 3: Update `_purl` and package keys in `src/vulnscout/sbom.py`**

In `src/vulnscout/sbom.py`:
```python
_PURL_TYPE = {"PyPI": "pypi", "npm": "npm", "Go": "golang"}

def _purl(package: Package) -> str:
    purl_type = _PURL_TYPE.get(package.ecosystem, package.ecosystem.lower())
    safe_name = "/.-_" if package.ecosystem in ("npm", "Go") else ".-_"
    name = quote(package.name, safe=safe_name)
    version = quote(package.version, safe=".-_+")
    return f"pkg:{purl_type}/{name}@{version}"
```
Also include `package.ecosystem` in `_unique_packages`, `_spdx_id`, `_namespace`, and `findings_by_component` keys so two ecosystems cannot collide.

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/test_sbom.py -q`
Expected: PASS

**Acceptance criteria:** CycloneDX and SPDX outputs emit `pkg:pypi/`, `pkg:npm/`, and `pkg:golang/` purls with `/` preserved in scoped npm and Go module paths and `@` percent-encoded as `%40`.

---

### Task 6: Ecosystem-neutral prompts, pipeline notices, CLI help, and version bump to 0.4.0

**Goal:** Update LLM system prompts and pipeline notices to ecosystem-neutral wording, include `ecosystem` in JSON output, update CLI `-r` help text, and bump version to `0.4.0`.

**Files:**
- Modify: `src/vulnscout/llm/prompts.py`
- Modify: `src/vulnscout/pipeline.py`
- Modify: `src/vulnscout/cli.py`
- Modify: `src/vulnscout/__init__.py`
- Modify: `pyproject.toml`
- Modify: `README.md`
- Test: `tests/test_cli.py`, `tests/test_prompts.py` (or existing prompt/pipeline test files)

**Interfaces:**
- Consumes: `LoadedSource`, `OSVStore`, `scan_packages`, `cyclonedx_json`, `spdx_text`
- Produces:
  - Ecosystem-neutral `_SYSTEM_EXPLAIN`, `_SYSTEM_EXPLAIN_UNDEFENDED`, `_SYSTEM_QA` in `src/vulnscout/llm/prompts.py`
  - Ecosystem-neutral `LIMITS_NOTICE` and `"ecosystem": finding.package.ecosystem` in `finding_dict` in `src/vulnscout/pipeline.py`
  - `__version__ = "0.4.0"` in `src/vulnscout/__init__.py` and `version = "0.4.0"` in `pyproject.toml`

- [ ] **Step 1: Inspect existing prompt/CLI tests and add failing tests in `tests/test_cli.py`**

```python
def test_prompts_are_ecosystem_neutral():
    from vulnscout.llm.prompts import _SYSTEM_EXPLAIN, _SYSTEM_QA
    assert "Python" not in _SYSTEM_EXPLAIN
    assert "Python" not in _SYSTEM_QA
    assert "software dependencies" in _SYSTEM_EXPLAIN

def test_cli_scan_npm_and_go_end_to_end(tmp_path, capsys):
    # Seed store from tests/fixtures/osv/querybatch_multi.json for lodash 4.17.15 and golang.org/x/text v0.3.7
    # Run main(["scan", "-r", "tests/fixtures/sources/package-lock.v3.json", "--db", str(db), "--no-llm", "--json"])
    # Assert exit 0, finding GHSA-jf85-cpcp-j695 on lodash with ecosystem == "npm", and "Not checked:" on stderr
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/test_cli.py -k "ecosystem_neutral or npm_and_go" -v`
Expected: FAIL (`"Python"` still present in `_SYSTEM_EXPLAIN` and `ecosystem` missing in CLI JSON payload)

- [ ] **Step 3: Update prompts, pipeline, CLI, README, and version to `0.4.0`**

1. In `src/vulnscout/llm/prompts.py`, replace `"a security assistant for Python dependencies"` with `"a security assistant for software dependencies"` in `_SYSTEM_EXPLAIN`, `_SYSTEM_EXPLAIN_UNDEFENDED`, and `_SYSTEM_QA`.
2. In `src/vulnscout/pipeline.py`:
   - Update `LIMITS_NOTICE` to: `"Covers Python (PyPI), npm (package-lock.json), and Go (go.sum) packages. 'No match' means no published vulnerability as of the last data update; it does not mean the software is safe. VulnScout supports a security review and does not replace one."`
   - Add `"ecosystem": finding.package.ecosystem` to `finding_dict`.
   - Key `packages_with_findings` by `(finding.package.ecosystem, finding.package.name)`.
3. In `src/vulnscout/cli.py`:
   - Include `"ecosystem": p.ecosystem` in each item of `payload["packages"]` in `_cmd_scan`.
   - Update `-r`/`--requirements` help strings to `"requirements.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock, package-lock.json or go.sum"` and parser description to `"Turn a dependency vulnerability scan into a ranked, source-cited action list."`
4. Set `__version__ = "0.4.0"` in `src/vulnscout/__init__.py` and `version = "0.4.0"` in `pyproject.toml`, and update `README.md` supported sources table.
5. Update any existing tests that assert the old `0.3.0` version or old `LIMITS_NOTICE` wording.

- [ ] **Step 4: Run full test suite and live CLI verification**

Run:
```bash
pytest -q
python -m vulnscout scan -r tests/fixtures/sources/package-lock.v3.json --no-llm
python -m vulnscout scan -r tests/fixtures/sources/go.sum --no-llm
```
Expected: All tests pass; both CLI runs exit `0`, print `Not checked:` on stderr for skipped fixture entries, and list parsed npm/Go packages.

**Acceptance criteria:** Full `pytest -q` suite passes, prompts and notices no longer call npm/Go packages "Python dependencies", CLI JSON and SBOM outputs carry npm/Go ecosystems, and version is `0.4.0`.

---

## Risks and Non-Goals

### Risks
- **Non-SemVer tags in `package-lock.json` or `go.sum`:** Git dependencies, `file:` links, or unusual tags cannot be compared with SemVer ranges; they must be surfaced in `Not checked:` via `LoadedSource.skipped` so users see what was skipped.
- **Case sensitivity in Go module paths:** Lowercasing Go paths breaks OSV lookups (`github.com/BurntSushi/toml` vs `github.com/burntsushi/toml`); `normalize_name(name, "Go")` must preserve exact case everywhere.
- **SQLite migration on existing user DBs:** `init_db()` runs on every CLI start; the `PRAGMA table_info(package_index)` check must be idempotent so already-migrated databases are untouched.

### Non-Goals
- No `package.json` (unpinned manifest), `yarn.lock`, `pnpm-lock.yaml`, or `go.mod` parsing in this phase; only `package-lock.json` and `go.sum`.
- No multi-ecosystem support in the HTTP API (`api.py`) or web dashboard, which remain Python requirements-text-only.
- No automatic execution of `npm` or `go` binaries to resolve unpinned dependencies.
