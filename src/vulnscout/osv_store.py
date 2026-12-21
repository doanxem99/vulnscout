"""SQLite storage for OSV advisories, the CISA KEV list and the LLM cache."""

from __future__ import annotations

import json
import math
import sqlite3
import tempfile
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import httpx
from cvss import CVSS4
from cvss.exceptions import CVSS4Error
from packaging.version import InvalidVersion, Version

from vulnscout import __version__
from vulnscout.config import DEFAULT_KEV_URL
from vulnscout.models import Advisory, AffectedRange, Package, normalize_name

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
OSV_BULK_BASE = "https://osv-vulnerabilities.storage.googleapis.com"
OSV_BULK_ECOSYSTEMS = ("PyPI", "npm", "Go", "crates.io", "RubyGems", "Packagist")
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH_LIMIT = 100
USER_AGENT = f"VulnScout/{__version__} (local Python dependency scanner)"
KEV_FALLBACK_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/"
    "known_exploited_vulnerabilities.json"
)
MAX_QUERY_PAGES = 100
SYNC_BATCH_LIMIT = 1000

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def cvss_v3_base_score(vector: str) -> float | None:
    """CVSS v3.0/v3.1 base score. Both versions share the same base formula.

    v3.1 only clarified rounding; v3.0 is scored with the same arithmetic, which
    matches the FIRST v3.0 example vectors. v4 vectors return None on purpose and
    the caller falls back to the qualitative severity label.
    """
    if not vector.startswith("CVSS:3.0/") and not vector.startswith("CVSS:3.1/"):
        return None
    try:
        m = dict(item.split(":", 1) for item in vector.split("/")[1:])
        scope = m["S"]
        pr = {"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
        if scope == "C":
            pr = {"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]]
        iss = 1 - (1 - _CIA[m["C"]]) * (1 - _CIA[m["I"]]) * (1 - _CIA[m["A"]])
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        exploitability = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr * _UI[m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    raw = min(impact + exploitability, 10)
    if scope == "C":
        raw = min(1.08 * raw, 10)
    return math.ceil(round(raw * 10, 6)) / 10


def cvss_v4_base_score(vector: str) -> float | None:
    """CVSS v4.0 base score; invalid or non-v4 vectors return None."""
    if not vector.startswith("CVSS:4.0/"):
        return None
    try:
        return float(CVSS4(vector).base_score)
    except (CVSS4Error, ValueError):
        return None


def _ranges_from_events(events: list[dict]) -> list[AffectedRange]:
    ranges: list[AffectedRange] = []
    introduced: str | None = None
    for event in events:
        if "introduced" in event:
            if introduced is not None:
                ranges.append(AffectedRange(introduced=introduced))
            introduced = event["introduced"]
        elif "fixed" in event:
            ranges.append(AffectedRange(introduced=introduced or "0", fixed=event["fixed"]))
            introduced = None
        elif "last_affected" in event:
            ranges.append(
                AffectedRange(introduced=introduced or "0", last_affected=event["last_affected"])
            )
            introduced = None
    if introduced is not None:
        ranges.append(AffectedRange(introduced=introduced))
    return ranges


def _lowest_fixed(ranges: tuple[AffectedRange, ...]) -> str | None:
    fixed = [r.fixed for r in ranges if r.fixed]
    if not fixed:
        return None
    # shortcut: PEP 440 ordering for every ecosystem; findings use the per-ecosystem
    # nearest fix from matching.fixed_version_for, so this is only the listed fallback.
    try:
        return str(min(fixed, key=Version))
    except InvalidVersion:
        return sorted(fixed)[0]


def advisory_from_osv(raw: dict, package_name: str, ecosystem: str = "PyPI") -> Advisory:
    summary = raw.get("summary") or ""
    details = raw.get("details") or ""
    if not summary:
        summary = next((ln.strip() for ln in details.splitlines() if ln.strip()), "")[:200]
    score = None
    severity_items = raw.get("severity", [])
    for item in severity_items:
        if item.get("type") == "CVSS_V3":
            score = cvss_v3_base_score(item.get("score", ""))
            if score is not None:
                break
    if score is None:
        for item in severity_items:
            if item.get("type") == "CVSS_V4":
                score = cvss_v4_base_score(item.get("score", ""))
                if score is not None:
                    break
    ranges: list[AffectedRange] = []
    versions: list[str] = []
    wanted = normalize_name(package_name, ecosystem)
    for affected in raw.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != ecosystem:
            continue
        if normalize_name(pkg.get("name", ""), ecosystem) != wanted:
            continue
        for version in affected.get("versions", []) or []:
            if isinstance(version, str) and version not in versions:
                versions.append(version)
        for entry in affected.get("ranges", []):
            if entry.get("type", "ECOSYSTEM") not in ("ECOSYSTEM", "SEMVER"):
                continue
            ranges.extend(_ranges_from_events(entry.get("events", [])))
    label = (raw.get("database_specific") or {}).get("severity")
    return Advisory(
        id=raw["id"],
        package_name=wanted,
        summary=summary or f"Advisory {raw['id']}",
        details=details,
        aliases=tuple(raw.get("aliases", [])),
        cvss_score=score,
        affected_ranges=tuple(ranges),
        fixed_version=_lowest_fixed(tuple(ranges)),
        references=tuple(r.get("url", "") for r in raw.get("references", []) if r.get("url")),
        severity_label=str(label).lower() if label else "",
        package_ecosystem=ecosystem,
        affected_versions=tuple(versions),
    )


class OSVStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.last_kev_source: str | None = None

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _delete_advisory(self, conn: sqlite3.Connection, advisory_id: str) -> None:
        conn.execute("DELETE FROM advisories WHERE id = ?", (advisory_id,))
        conn.execute("DELETE FROM package_index WHERE advisory_id = ?", (advisory_id,))

    def _indexed_ids(self, package_name: str, ecosystem: str = "PyPI") -> set[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT advisory_id FROM package_index WHERE ecosystem = ? AND package_name = ?",
                (ecosystem, normalize_name(package_name, ecosystem)),
            ).fetchall()
        return {row[0] for row in rows}

    def init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS advisories (
                    id TEXT PRIMARY KEY,
                    raw_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS package_index (
                    ecosystem TEXT NOT NULL DEFAULT 'PyPI',
                    package_name TEXT NOT NULL,
                    advisory_id TEXT NOT NULL,
                    PRIMARY KEY (ecosystem, package_name, advisory_id)
                );
                CREATE TABLE IF NOT EXISTS kev (
                    cve_id TEXT PRIMARY KEY,
                    date_added TEXT,
                    raw_json TEXT
                );
                CREATE TABLE IF NOT EXISTS epss (
                    cve_id TEXT PRIMARY KEY,
                    score REAL NOT NULL,
                    percentile REAL NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS cache (
                    cache_key TEXT PRIMARY KEY,
                    response_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS synced_packages (
                    ecosystem TEXT NOT NULL,
                    package_name TEXT NOT NULL,
                    version TEXT NOT NULL,
                    synced_at TEXT NOT NULL,
                    PRIMARY KEY (ecosystem, package_name, version)
                );
                CREATE TABLE IF NOT EXISTS synced_ecosystems (
                    ecosystem TEXT PRIMARY KEY,
                    synced_at TEXT NOT NULL
                );
                """
            )
            columns = [row[1] for row in conn.execute("PRAGMA table_info(package_index)")]
            if columns and "ecosystem" not in columns:
                conn.executescript(
                    """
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
                    """
                )

    def _record_coverage(
        self, conn: sqlite3.Connection, packages: list[Package], now: str
    ) -> None:
        conn.executemany(
            "INSERT OR REPLACE INTO synced_packages VALUES (?, ?, ?, ?)",
            [
                (
                    package.ecosystem,
                    normalize_name(package.name, package.ecosystem),
                    package.version,
                    now,
                )
                for package in packages
            ],
        )

    def delete_synced_packages(self, packages: list[Package]) -> None:
        if not packages:
            return
        with self._connect() as conn:
            conn.executemany(
                "DELETE FROM synced_packages "
                "WHERE ecosystem = ? AND package_name = ? AND version = ?",
                [
                    (
                        package.ecosystem,
                        normalize_name(package.name, package.ecosystem),
                        package.version,
                    )
                    for package in packages
                ],
            )

    def unsynced_packages(self, packages: list[Package]) -> list[Package]:
        if not packages:
            return []
        with self._connect() as conn:
            covered = set(
                conn.execute(
                    "SELECT ecosystem, package_name, version FROM synced_packages"
                ).fetchall()
            )
            ecosystems = {
                row[0]
                for row in conn.execute("SELECT ecosystem FROM synced_ecosystems")
            }
        return [
            package
            for package in packages
            if package.ecosystem not in ecosystems
            and (
                package.ecosystem,
                normalize_name(package.name, package.ecosystem),
                package.version,
            )
            not in covered
        ]

    def _ingest_ecosystem_zip(self, archive_file, ecosystem: str) -> int:
        now = datetime.now(timezone.utc).isoformat()
        stored = 0
        with zipfile.ZipFile(archive_file) as archive, self._connect() as conn:
            for name in archive.namelist():
                if not name.endswith(".json"):
                    continue
                try:
                    raw = json.loads(archive.read(name))
                except ValueError:
                    continue
                if not isinstance(raw, dict) or not raw.get("id"):
                    continue
                advisory_id = raw["id"]
                if raw.get("withdrawn"):
                    self._delete_advisory(conn, advisory_id)
                    continue
                conn.execute(
                    "INSERT OR REPLACE INTO advisories VALUES (?, ?, ?)",
                    (advisory_id, json.dumps(raw), now),
                )
                stored += 1
                for affected in raw.get("affected", []):
                    package = affected.get("package") or {}
                    if package.get("ecosystem") != ecosystem:
                        continue
                    package_name = package.get("name")
                    if not package_name:
                        continue
                    conn.execute(
                        "INSERT OR IGNORE INTO package_index VALUES (?, ?, ?)",
                        (
                            ecosystem,
                            normalize_name(package_name, ecosystem),
                            advisory_id,
                        ),
                    )
            conn.execute(
                "INSERT OR REPLACE INTO synced_ecosystems VALUES (?, ?)",
                (ecosystem, now),
            )
        return stored

    def sync_ecosystem(
        self, ecosystem: str, client: httpx.Client | None = None
    ) -> int:
        if ecosystem not in OSV_BULK_ECOSYSTEMS:
            raise ValueError(f"unsupported OSV bulk ecosystem: {ecosystem}")
        owned = client is None
        client = client or httpx.Client(
            timeout=300,
            follow_redirects=True,
            headers={"User-Agent": USER_AGENT},
        )
        url = f"{OSV_BULK_BASE}/{ecosystem}/all.zip"
        try:
            with tempfile.TemporaryFile() as archive_file:
                with client.stream("GET", url) as response:
                    response.raise_for_status()
                    for chunk in response.iter_bytes():
                        if chunk:
                            archive_file.write(chunk)
                archive_file.seek(0)
                return self._ingest_ecosystem_zip(archive_file, ecosystem)
        finally:
            if owned:
                client.close()

    def sync_ecosystems(
        self, ecosystems: list[str], client: httpx.Client | None = None
    ) -> int:
        total = 0
        for ecosystem in dict.fromkeys(ecosystems):
            total += self.sync_ecosystem(ecosystem, client=client)
        return total

    def upsert_advisories_from_osv_batch(
        self, packages: list[Package], batch_json: dict
    ) -> int:
        now = datetime.now(timezone.utc).isoformat()
        rows = batch_json.get("results", [])
        stored = 0
        with self._connect() as conn:
            for package, result in zip(packages, rows):
                name = normalize_name(package.name, package.ecosystem)
                for vuln in result.get("vulns", []):
                    if vuln.get("withdrawn"):
                        self._delete_advisory(conn, vuln["id"])
                        continue
                    conn.execute(
                        "INSERT OR REPLACE INTO advisories VALUES (?, ?, ?)",
                        (vuln["id"], json.dumps(vuln), now),
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO package_index VALUES (?, ?, ?)",
                        (package.ecosystem, name, vuln["id"]),
                    )
                    stored += 1
            self._record_coverage(conn, packages[: len(rows)], now)
        return stored

    def sync_packages(
        self, packages: list[Package], client: httpx.Client | None = None
    ) -> int:
        if not packages:
            return 0
        owned = client is None
        client = client or httpx.Client(timeout=60, headers={"User-Agent": USER_AGENT})
        try:
            existing = {
                (p.ecosystem, normalize_name(p.name, p.ecosystem)): self._indexed_ids(
                    p.name, p.ecosystem
                )
                for p in packages
            }
            results: list[dict] = []
            for start in range(0, len(packages), SYNC_BATCH_LIMIT):
                chunk = packages[start : start + SYNC_BATCH_LIMIT]
                body = {
                    "queries": [
                        {
                            "package": {"name": p.name, "ecosystem": p.ecosystem},
                            "version": p.version,
                        }
                        for p in chunk
                    ]
                }
                response = client.post(OSV_BATCH_URL, json=body)
                response.raise_for_status()
                data = response.json()
                results.extend(
                    self._fetch_remaining_pages(client, body["queries"], data["results"])
                )
            stored, failures, failed_packages = self._store_full_records(
                client, packages, results
            )
            if failed_packages:
                self.delete_synced_packages(failed_packages)
            self._reconcile_stale(client, packages, results, existing)
            if failures:
                sample = "; ".join(
                    f"{advisory_id}: {message}"
                    for advisory_id, message in list(failures.items())[:3]
                )
                raise httpx.HTTPError(
                    f"Failed to fetch {len(failures)} advisory record(s): {sample}"
                )
            return stored
        finally:
            if owned:
                client.close()

    def _fetch_remaining_pages(
        self, client: httpx.Client, queries: list[dict], results: list[dict]
    ) -> list[dict]:
        """querybatch pages at 1,000 vulnerabilities; follow the token or miss findings."""
        for index, result in enumerate(results):
            seen_tokens: set[str] = set()
            pages = 0
            while result.get("next_page_token"):
                token = str(result["next_page_token"])
                if token in seen_tokens or pages >= MAX_QUERY_PAGES:
                    break
                seen_tokens.add(token)
                pages += 1
                query = dict(queries[index])
                query["page_token"] = token
                page_response = client.post(OSV_BATCH_URL, json={"queries": [query]})
                page_response.raise_for_status()
                page = page_response.json()["results"][0]
                result["vulns"] = list(result.get("vulns") or []) + list(
                    page.get("vulns") or []
                )
                result["next_page_token"] = page.get("next_page_token")
        return results

    def _stored_raw_records(self, ids: list[str]) -> dict[str, dict]:
        if not ids:
            return {}
        stored: dict[str, dict] = {}
        with self._connect() as conn:
            for start in range(0, len(ids), 400):
                chunk = ids[start : start + 400]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT id, raw_json FROM advisories WHERE id IN ({placeholders})",
                    chunk,
                ).fetchall()
                for advisory_id, raw_json in rows:
                    stored[advisory_id] = json.loads(raw_json)
        return stored

    def _reconcile_stale(
        self,
        client: httpx.Client,
        packages: list[Package],
        results: list[dict],
        existing: dict[tuple[str, str], set[str]],
    ) -> None:
        """Refresh or drop advisories that were indexed before but are absent now."""
        tasks: list[tuple[str, str, str]] = []
        for package, result in zip(packages, results):
            name = normalize_name(package.name, package.ecosystem)
            current = {vuln["id"] for vuln in result.get("vulns", [])}
            for advisory_id in sorted(existing.get((package.ecosystem, name), set()) - current):
                tasks.append((package.ecosystem, name, advisory_id))
        if not tasks:
            return

        def fetch_stale(task: tuple[str, str, str]) -> tuple[tuple[str, str, str], str, dict | None]:
            _, _, advisory_id = task
            try:
                response = client.get(f"{OSV_VULN_URL}/{advisory_id}")
                if response.status_code == 404:
                    return task, "missing", None
                response.raise_for_status()
                return task, "raw", response.json()
            except httpx.HTTPError:
                return task, "skip", None

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(fetch_stale, tasks))
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            for (ecosystem, name, advisory_id), kind, raw in outcomes:
                if kind == "skip":
                    continue
                if kind == "missing" or (raw is not None and raw.get("withdrawn")):
                    self._delete_advisory(conn, advisory_id)
                    continue
                conn.execute(
                    "INSERT OR REPLACE INTO advisories VALUES (?, ?, ?)",
                    (advisory_id, json.dumps(raw), now),
                )
                conn.execute(
                    "INSERT OR IGNORE INTO package_index VALUES (?, ?, ?)",
                    (ecosystem, name, advisory_id),
                )

    def _store_full_records(
        self, client: httpx.Client, packages: list[Package], results: list[dict]
    ) -> tuple[int, dict[str, str], list[Package]]:
        """querybatch returns stubs without ranges, so fetch each full record once."""
        stubs = {
            vuln["id"]: vuln for result in results for vuln in result.get("vulns", [])
        }
        stored = self._stored_raw_records(list(stubs))
        to_fetch = [
            vuln_id
            for vuln_id, stub in stubs.items()
            if not (
                stub.get("modified")
                and vuln_id in stored
                and stored[vuln_id].get("modified") == stub.get("modified")
            )
        ]
        full: dict[str, dict] = {}
        failures: dict[str, str] = {}

        def fetch(vuln_id: str) -> tuple[str, dict | None, str | None]:
            try:
                response = client.get(f"{OSV_VULN_URL}/{vuln_id}")
                response.raise_for_status()
                return vuln_id, response.json(), None
            except httpx.HTTPError as exc:
                return vuln_id, None, " ".join(str(exc).split())[:200]

        with ThreadPoolExecutor(max_workers=8) as pool:
            for vuln_id, record, error in pool.map(fetch, to_fetch):
                if error is not None:
                    failures[vuln_id] = error
                elif record is not None:
                    full[vuln_id] = record

        def record_for(vuln_id: str) -> dict:
            if vuln_id in full:
                return full[vuln_id]
            if vuln_id in stored:
                return stored[vuln_id]
            return stubs[vuln_id]

        enriched = {
            "results": [
                {
                    "vulns": [
                        record_for(vuln["id"])
                        for vuln in result.get("vulns", [])
                        if vuln["id"] not in failures
                    ]
                }
                for result in results
            ]
        }
        stored_count = self.upsert_advisories_from_osv_batch(packages, enriched)
        failed_packages = [
            package
            for package, result in zip(packages, results)
            if any(
                vuln["id"] in failures for vuln in result.get("vulns", [])
            )
        ]
        return stored_count, failures, failed_packages

    def upsert_kev_json(self, kev_json: dict) -> int:
        entries = kev_json.get("vulnerabilities")
        if not isinstance(entries, list) or not entries:
            raise ValueError(
                "KEV payload has no vulnerabilities list; the existing catalog is kept"
            )
        with self._connect() as conn:
            conn.execute("DELETE FROM kev")
            for entry in entries:
                conn.execute(
                    "INSERT OR REPLACE INTO kev VALUES (?, ?, ?)",
                    (entry["cveID"], entry.get("dateAdded"), json.dumps(entry)),
                )
        return len(entries)

    def sync_kev(self, client: httpx.Client | None = None, url: str = DEFAULT_KEV_URL) -> int:
        """Download the KEV catalog; fall back to CISA's official GitHub mirror."""
        owned = client is None
        client = client or httpx.Client(
            timeout=120, follow_redirects=True, headers={"User-Agent": USER_AGENT}
        )
        candidates = [url]
        if url == DEFAULT_KEV_URL:
            candidates.append(KEV_FALLBACK_URL)
        last_error: Exception | None = None
        try:
            for candidate in candidates:
                try:
                    response = client.get(candidate)
                    response.raise_for_status()
                    data = response.json()
                    count = self.upsert_kev_json(data)
                except (httpx.HTTPError, ValueError) as exc:
                    last_error = exc
                    continue
                self.last_kev_source = candidate
                return count
        finally:
            if owned:
                client.close()
        raise httpx.HTTPError(f"KEV download failed from {candidates}: {last_error}")

    def stored_cve_ids(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT raw_json FROM advisories").fetchall()
        cves: set[str] = set()
        for (raw_json,) in rows:
            try:
                raw = json.loads(raw_json)
            except (TypeError, json.JSONDecodeError):
                continue
            values = [raw.get("id"), *(raw.get("aliases") or [])]
            for value in values:
                if isinstance(value, str) and value.startswith("CVE-"):
                    cves.add(value)
        return sorted(cves)

    def sync_epss(
        self,
        client: httpx.Client | None = None,
        cves: list[str] | None = None,
        url: str = EPSS_API_URL,
    ) -> int:
        targets = sorted(
            {
                cve
                for cve in (cves if cves is not None else self.stored_cve_ids())
                if isinstance(cve, str) and cve.startswith("CVE-")
            }
        )
        if not targets:
            return 0
        owned = client is None
        client = client or httpx.Client(timeout=60, headers={"User-Agent": USER_AGENT})
        now = datetime.now(timezone.utc).isoformat()
        total = 0
        try:
            with self._connect() as conn:
                for start in range(0, len(targets), EPSS_BATCH_LIMIT):
                    chunk = targets[start : start + EPSS_BATCH_LIMIT]
                    response = client.get(url, params={"cve": ",".join(chunk)})
                    response.raise_for_status()
                    for item in response.json().get("data", []):
                        cve_id = item.get("cve")
                        if not isinstance(cve_id, str) or cve_id not in chunk:
                            continue
                        try:
                            score = float(item["epss"])
                            percentile = float(item["percentile"])
                        except (KeyError, TypeError, ValueError):
                            continue
                        updated = item.get("date") or now
                        conn.execute(
                            "INSERT OR REPLACE INTO epss VALUES (?, ?, ?, ?)",
                            (cve_id, score, percentile, updated),
                        )
                        total += 1
        finally:
            if owned:
                client.close()
        return total

    @staticmethod
    def _epss_scores(
        conn: sqlite3.Connection, advisories: list[Advisory]
    ) -> dict[str, tuple[float, float]]:
        cves = sorted(
            {
                cve
                for advisory in advisories
                for cve in (advisory.id, *advisory.aliases)
                if cve.startswith("CVE-")
            }
        )
        scores: dict[str, tuple[float, float]] = {}
        for start in range(0, len(cves), 400):
            chunk = cves[start : start + 400]
            placeholders = ", ".join("?" for _ in chunk)
            rows = conn.execute(
                f"SELECT cve_id, score, percentile FROM epss WHERE cve_id IN ({placeholders})",
                chunk,
            ).fetchall()
            for cve_id, score, percentile in rows:
                scores[cve_id] = (float(score), float(percentile))
        return scores

    def get_advisories_for_packages(
        self, packages: list[Package]
    ) -> dict[tuple[str, str], list[Advisory]]:
        """Advisories for many packages over one connection, keyed by (ecosystem, name)."""
        keys = list(
            dict.fromkeys(
                (package.ecosystem, normalize_name(package.name, package.ecosystem))
                for package in packages
            )
        )
        result: dict[tuple[str, str], list[Advisory]] = {key: [] for key in keys}
        if not keys:
            return result
        seen: dict[tuple[str, str], set[str]] = {key: set() for key in keys}
        pending: list[tuple[tuple[str, str], Advisory]] = []
        with self._connect() as conn:
            for start in range(0, len(keys), 400):
                chunk = keys[start : start + 400]
                placeholders = ", ".join(["(?, ?)"] * len(chunk))
                params = [value for key in chunk for value in key]
                rows = conn.execute(
                    "SELECT p.ecosystem, p.package_name, a.raw_json "
                    "FROM package_index p JOIN advisories a ON a.id = p.advisory_id "
                    f"WHERE (p.ecosystem, p.package_name) IN ({placeholders}) "
                    "ORDER BY p.ecosystem, p.package_name, a.id",
                    params,
                ).fetchall()
                for ecosystem, name, raw_json in rows:
                    key = (ecosystem, name)
                    raw = json.loads(raw_json)
                    if raw["id"] in seen[key] or raw.get("withdrawn"):
                        continue
                    advisory = advisory_from_osv(raw, name, ecosystem)
                    if not advisory.affected_ranges and not advisory.affected_versions:
                        continue
                    seen[key].add(raw["id"])
                    pending.append((key, advisory))
            epss = self._epss_scores(conn, [advisory for _, advisory in pending])
        for key, advisory in pending:
            all_cves = (advisory.id, *advisory.aliases)
            scores = [epss[cve] for cve in all_cves if cve in epss]
            if scores:
                score, percentile = max(scores)
                advisory = replace(
                    advisory,
                    epss_score=score,
                    epss_percentile=percentile,
                )
            result[key].append(advisory)
        return result

    def get_advisories_for_package(
        self, package_name: str, ecosystem: str = "PyPI"
    ) -> list[Advisory]:
        name = normalize_name(package_name, ecosystem)
        package = Package(name, "", name, ecosystem=ecosystem)
        return self.get_advisories_for_packages([package]).get((ecosystem, name), [])

    def package_names(self) -> list[tuple[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT ecosystem, package_name FROM package_index "
                "ORDER BY ecosystem, package_name"
            ).fetchall()
        return [(row[0], row[1]) for row in rows]

    def latest_update(self) -> str | None:
        """Newest advisory write time, used as the dashboard's data freshness date."""
        with self._connect() as conn:
            row = conn.execute("SELECT MAX(updated_at) FROM advisories").fetchone()
        return row[0] if row else None

    def synced_ecosystems(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT ecosystem FROM synced_ecosystems ORDER BY ecosystem"
            ).fetchall()
        return [row[0] for row in rows]

    def kev_ids(self) -> set[str]:
        with self._connect() as conn:
            return {row[0] for row in conn.execute("SELECT cve_id FROM kev")}

    def cache_get(self, key: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT response_json FROM cache WHERE cache_key = ?", (key,)
            ).fetchone()
        return json.loads(row[0]) if row else None

    def cache_set_many(self, entries: list[tuple[str, dict]]) -> None:
        if not entries:
            return
        now = time.time()
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO cache VALUES (?, ?, ?)",
                [(key, json.dumps(value), now) for key, value in entries],
            )
