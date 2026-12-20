# Design

<!-- impeccable:design-schema 1 -->

Visual authority for the VulnScout dashboard at `GET /`. Product truth lives in
[PRODUCT.md](PRODUCT.md); the route strategy lives in
`.impeccable/surfaces/src-vulnscout-dashboard-static-index-html.md`.

## Direction

A maintenance record book for dependencies. Each finding is a stamped entry in a ruled
ledger that reranks in place. The world contributes type, palette, density and one
signature move; navigation and controls stay standard web controls.

Signature move: the record gutter. Rank sits in a left margin column separated by a
hairline; status is a printed stamp in square corners, and a known-exploited stamp holds
its vermilion fill for a moment after a scan so a changed record is noticed.

## Palette

| Token | Value | Job |
| --- | --- | --- |
| `--paper` | `#efe9dc` | Bone ground. Deliberate record-stock choice, pinned by the user. |
| `--paper-2` | `#e6dfcf` | Quiet secondary ground. |
| `--ink` | `#14181c` | Body and heading text. |
| `--ink-soft` | `#4a4335` | Secondary text, labels, reasons. |
| `--rule` | `#c2b7a0` | Hairline rules between records. |
| `--rail` | `#1f262c` | Input rail ground. |
| `--rail-ink` | `#eee7d8` | Text on the rail. |
| `--rail-soft` | `#a9b2b8` | Secondary rail text. |
| `--stamp` | `#b5392b` | Known-exploited stamp, critical severity, withheld output, errors. |
| `--action` | `#2b4c7e` | Links, ask action. |
| `--warn` | `#7d5200` | Medium severity stamp. |
| `--ok` | `#2e5c46` | Low severity stamp. |

Colour never carries meaning alone: every stamp prints its word.

## Type

System stacks only, because the product must work offline with no external font fetch.
Sans for prose: `ui-sans-serif, system-ui, "Segoe UI", Helvetica, Arial, sans-serif`.
Mono for record numbers, package versions, advisory IDs, stamps and links:
`ui-monospace, "Cascadia Mono", "SFMono-Regular", Consolas, "Liberation Mono", monospace`.
Mono is functional here (identifiers and tabular numbers), not a costume.

Scale: h1 `clamp(1.35rem, 2vw, 1.7rem)`; record title 0.98rem/650; body 0.9rem;
reasons 0.75rem; functional micro-labels at 0.75rem minimum; prose measure 68ch.

## Layout

Two columns: a 20rem dark rail (input, mode, explanation length, scan action) and a fluid
main column. The rail is sticky on desktop and stacks above the content at 1024px or less;
the content uses the full width at 641-1024px. The main column opens with a decision summary,
then the package ledger, the no-match section, the export actions, the follow-up question,
and the limits notice.

The ledger has two levels. Packages are numbered 01-n in priority order; advisory records
restart at 01 inside each package. A toolbar above the ledger filters by package name or
severity, sorts by priority, name or advisory count, and expands or collapses every package;
the package numbers keep their priority position under any sort. A package row answers "what
do I upgrade": installed version, advisory count, worst severity or the known-exploited
stamp, the selected published fix with a computed scope note, and the `Show` / `Hide`,
`Use minimum` / `Use highest`, and `Copy` buttons. Header and actions precede the advisory
records list in DOM and visual order, so keyboard focus reaches package actions before record
links. The first package opens by default; every other package stays collapsed, and the open
state survives filter, sort and fix rebuilds. A ledger note states the ordering rule and the
difference between the package fix and each advisory minimum. Advisory records keep the rank
gutter with a hairline divider, inset under the package row. Below 640px the package header
and actions stack in one column so the name never wraps per character.

## Components

- Stamp: square corners, 1px currentColor border, mono 0.7rem, uppercase, letterspaced.
- Fix stamp: `FIX <version>` in the low/ok green; `NO FIX` in soft ink. The advisory
  `fixed_version` is the only version authority on the page. The package stamp carries a
  computed scope note: `clears all N` when every advisory has a fix at or below the value,
  otherwise `fixes X of N; Y open`.
- Fix choice: `Use minimum` / `Use highest` in the package action row, only when the two
  differ. Minimum is the top-ranked advisory's fix; both choices compute cleared coverage
  against every advisory `fixed_version`. The ledger note follows the active sort and the
  selected fix mode. Copy follows the selected value; copy-all uses each package's selection.
- Toolbar: paper-toned search, severity and sort controls at 36px, one `Expand all` /
  `Collapse all` toggle, and a live `Showing N of M packages` count. Search and selects fill
  the row below 640px.
- Model text: a `Model summary` micro-label; deterministic fix and action always precede it.
  Prose that contradicts the advisory fix is withheld with the reason.
- Scan button: paper fill on the dark rail, mono uppercase, 36px minimum height.
- Stop control: outline button under the scan button, visible only while explanations run.
- Record: hairline bottom border only; no cards, no shadows, no rounded containers.
- Package row: same hairline rhythm, no container chrome; the disclosure is a 36px
  `Show` / `Hide` button with `aria-expanded` and `aria-controls`.
- Sources row: mono links to OSV, NVD and one named advisory reference.
- Answer block: 1px left rule, prose, cited IDs as links.
- Follow-up field: square 1px border, 36px minimum height.
- Glossary: native `<details>` in the limits footer; six plain-language terms for KEV, CVSS,
  advisory, build gate, fix choice and withheld summaries; single-column below 640px.
- Coarse pointers (touch screens) raise controls, summaries and form fields to 44px and form
  text to 1rem so targets stay tappable and mobile browsers do not zoom on focus. The file
  input's filename text stays 0.75rem; its selector button keeps 1rem.

## States

Hover darkens actions; focus-visible draws a 2px outline (paper-tinted on the rail); keyboard
scans keep a visible focus ring on the heading, while mouse scans do not; disabled buttons
drop to 55% opacity and change the label to the running action. A scan runs in two phases: `Matching` renders the
deterministic packages and records immediately, then `Writing explanations` fills model
prose; `Stop explanations` aborts the second phase and keeps the matched records. While a
scan runs, the result list carries `aria-busy` and a stale note names the previous results.
Errors print in stamp red inside the record column with `role="alert"`, receive focus, and
offer `Try again`. An empty dependency list never submits: the field shows an inline error
and keeps the previous result. The empty state explains that no published advisory matched
and that this is not proof of safety. The limits footer prints the last data update time from
`/health`. All advisory text is inserted with `textContent`, never `innerHTML`.

## Motion

One authored moment: records settle in with a 160ms lift from an already-visible state, and
a known-exploited stamp holds its vermilion fill for 1400ms, then clears.
`prefers-reduced-motion: reduce` removes the entrance animation; the stamp still holds its
fill for 1400ms and clears, so no highlight persists.

## Accessibility

WCAG 2.1 AA target: visible focus rings, 4.5:1 body and placeholder contrast, 36px desktop
controls and 44px touch controls (above the 24px WCAG 2.5.8 minimum),
labels for every input, `aria-live` on the scan status and answer regions, severity printed
as text, tables avoided in favour of a semantic list structure, and the results heading
receives programmatic focus after a scan for screen-reader users. The package disclosure is a
`Show` / `Hide` button with `aria-expanded` and `aria-controls`; actions precede records in
DOM order. Every reference link names its advisory, and the error region takes focus on mobile.

## Known deliberate deviations

- The bone ground trips a generic "cream palette" detector warning. It is the pinned
  record-stock ground of this direction, not a default; the rail supplies the contrast.
- Full-page screenshots in headless Edge render a minimum viewport near 500px, so mobile
  evidence uses that width rather than 390px.
