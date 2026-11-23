---
version: 1
slug: "src-vulnscout-dashboard-static-index-html"
primary_target: "src/vulnscout/dashboard/static/index.html"
related_targets: []
---

# Surface: VulnScout dashboard

Scope: the single dashboard served at `GET /` by the FastAPI app, opened on localhost. Mode: operate.
Audience: a developer on their own laptop, before a release or dependency bump, with one `requirements.txt`.
Job: paste dependencies, scan, read the ranked records top to bottom, see why each ranks where it does, and take the named fix.
Action: scan; read; ask a follow-up; copy the upgrade.
Proof: real advisory IDs, KEV status, CVSS, the fixing version, source links, and the plugin's own limits notice.
Constraints: offline, vanilla HTML/CSS/JS in one file, no build step, no external fonts or CDN, WCAG AA.

## Direction contract

THESIS: The scan is a maintenance record book, not a dashboard: every finding is a stamped entry in a ruled ledger that reranks in place. It refuses KPI tiles, floating card grids, and a dark neon console.

OWN-WORLD: bone paper #efe9dc ground, ink #14181c text, dark rail #1f262c for input, hairline rules at one pixel, vermilion #b5392b reserved for exploited/KEV stamps and critical severity, deep blue #2b4c7e for actions, monospace for record numbers, versions and advisory IDs, system sans for prose. Square corners; status is a printed stamp, never a colored pill.

STORY: The visitor understands the shape of the risk in one line, opens the first record, sees a plain-language cause, the fixed version, and the source, then upgrades and verifies.

FIRST VIEWPORT: A dark rail about 340px wide holds the dependency field, mode choice with the DeepSeek notice, and the scan action. The main column opens with a record summary line (records, exploited stamp count, packages with no published advisory), then ranked entries: rank in the left gutter, stamp column, then package, summary, explanation, fix and sources. Limits sit at the foot of the column.

FORM: candidate 5 of 7, the service-record family; seed: 67b0585a5f97f4a6.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance.
