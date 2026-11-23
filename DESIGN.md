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

Scale: h1 `clamp(1.6rem, 2.6vw, 2.15rem)`; record title 1.05rem/650; body 0.95rem;
reasons 0.75rem; functional micro-labels at 0.7rem minimum; prose measure 68ch.

## Layout

Two columns: a 23rem dark rail (input, mode, explanation length, scan action) and a fluid
main column. The rail is sticky on desktop and stacks above the content below 900px. The
main column opens with a record summary line, then the ranked record list, the no-match
section, the follow-up question, and the limits notice.

Records: `3.4rem` rank gutter with a hairline divider, then the record body. Rank is
1-based and zero-padded; ties are deterministic.

## Components

- Stamp: square corners, 1px currentColor border, mono 0.7rem, uppercase, letterspaced.
- Scan button: paper fill on the dark rail, mono uppercase, 44px minimum height.
- Record: hairline bottom border only; no cards, no shadows, no rounded containers.
- Sources row: mono links to OSV, NVD and one advisory reference.
- Answer block: 1px left rule, prose, cited IDs as links.
- Follow-up field: square 1px border, 44px minimum height.

## States

Hover darkens actions; focus-visible draws a 2px outline (paper-tinted on the rail);
disabled buttons drop to 55% opacity and change the label to the running action; errors
print in stamp red inside the record column with `role="alert"`; the empty state explains
that no published advisory matched and that this is not proof of safety. Loading disables
the scan button and writes "Scanning" into the summary line. All advisory text is inserted
with `textContent`, never `innerHTML`.

## Motion

One authored moment: records settle in with a 120ms fade-and-lift, and a known-exploited
stamp holds a vermilion fill for about a second after a scan, then returns to outline
style. `prefers-reduced-motion: reduce` disables both.

## Accessibility

WCAG 2.1 AA target: visible focus rings, 4.5:1 body contrast, 44px controls, labels for
every input, `aria-live` on the summary and answer regions, severity printed as text,
tables avoided in favour of a semantic ordered list, and the results heading receives
programmatic focus after a scan for screen-reader users.

## Known deliberate deviations

- The bone ground trips a generic "cream palette" detector warning. It is the pinned
  record-stock ground of this direction, not a default; the rail supplies the contrast.
- Full-page screenshots in headless Edge render a minimum viewport near 500px, so mobile
  evidence uses that width rather than 390px.
