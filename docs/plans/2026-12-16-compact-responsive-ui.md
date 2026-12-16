# Plan: compact and responsive dashboard UI

Date: 2026-12-16
Status: approved by the user ("make the UI more compact ... button padding is a bit large ...
responsive when resizing").

## Audit of current UI (0.9.4)

Playwright sweep at 23 widths (320-1920) and live resize:

- No horizontal overflow, overlap or clipping at any width; layout does reflow.
- Weak points:
  1. Every control is 44px tall with generous padding (ask button 17.6px inline, exports
     14.4px, tools 12.8px, copy/fix/toggle 11.2px). Package actions stack vertically:
     first package line is 156px tall for three 44px buttons; page is 2067px with one
     package open.
  2. Rail/top spacing is tall: rail is 872-985px at <=900px, so results start below the
     first screen on mobile; textarea is 11rem; fields use 1.4rem gaps; main top padding
     2.25rem, h1 clamp up to 2.15rem, record padding 1.4/1.5rem.
  3. Between 901 and ~1024px the 23rem rail leaves 533-656px for main; the package
     header main column shrinks to 143px at 901 and the toolbar wraps into 4 rows.
  4. Toolbar search grows and pushes the showing count onto its own row even at 1440.
  5. The 2px h1 focus ring shows for mouse-triggered scans and reads as a stray selection.

## Changes (`src/vulnscout/dashboard/static/index.html`, `DESIGN.md`)

- Compact control scale: 36px (2.25rem) buttons, selects, search and ask input; inline
  button padding reduced to 0.55-0.7rem; file selector button tightened.
- Package actions become one horizontal, right-aligned row below the header (left-aligned
  at <=640px), keeping DOM order before records; header padding 0.5rem.
- Tighten rail spacing (padding, field gaps, textarea 6.5rem, lede, mode notes, hint,
  status, advanced), main spacing (top padding, h1 scale, summary, gate, note, toolbar,
  package/record padding and margins, sections, ask, limits).
- Responsive breakpoints: side rail only above 1024px; stacked below; 641-1024 keeps full
  width content; <=640 stacks package header and full-width toolbar controls. Toolbar
  search flex-basis 10rem; selects auto; count nowrap so desktop fits one row.
- `h1:focus-visible` instead of `h1:focus` so keyboard users keep the ring and mouse users
  do not see a box after scanning.
- Update DESIGN.md spacing/breakpoint/control claims (36px controls, 1024px stack).

## Verification

- Re-run Playwright width sweep (320-1920 plus live resizing): zero overflow; no overlap;
  first package line height drops from 156 to about 90-100px; rail height below 700px at
  390px; toolbar one row at >=1280; no cramped header at 901-1024 (stacked below 1024).
- Screenshots at 1440, 1024, 768, 640, 390, 320 inspected.
- Lighthouse accessibility 100; detector unchanged; pytest green.
- Refresh README screenshots from the compact UI.
