# Implementation: compact and responsive dashboard UI

Plan: `docs/plans/2026-12-16-compact-responsive-ui.md`. Version 0.9.5.

## Goal

Make the dashboard visually denser with smaller button padding and fix the cramped
901-1024px layout and tall mobile rail, while keeping every interaction accessible.

## Files

- `src/vulnscout/dashboard/static/index.html`: CSS scale, spacing, package action row,
  breakpoints, h1 focus-visible.
- `DESIGN.md`: spacing, control height and breakpoint updates.
- `README.md` screenshots refreshed from the live compact UI.
- Tests: existing suite + Playwright width sweep.

## Verification

- Playwright sweep at 21 widths (320-1920) plus live resizing with all packages open:
  zero horizontal overflow, zero clipped elements, no header/action/fix/list overlap.
- First package row line height: 80px on desktop (was 156px); 107px at 641-480px; 129px at
  390-320px. Package actions stay one 36px row and precede records in DOM and visual order.
- Rail: 320px sticky at 1025px and above; stacked full width at 1024px and below. Height at
  390px is 703px (was 929px); at 1024px below the rail, main starts at 648px.
- Toolbar: one row at 1440px and 1280px; wraps cleanly below. Count stays on its own line
  only where it must wrap.
- Keyboard vs mouse focus: mouse-triggered scan leaves no outline on the results heading;
  keyboard focus retains the focus ring.
- Interaction checks at 390px: Hide/Show toggles `aria-expanded`, Use minimum/highest swaps
  `FIX 3.4.4 clears all 7` and `FIX 3.1.3 fixes 3 of 7; 4 open`; no console errors.
- Touch emulation (`hasTouch`, 390/360/320px): zero overflow; controls 44px tall; form text
  16px to prevent mobile focus zoom, including Advanced compression and fail-on selects;
  rail height 729px at 390px (874px with Advanced open).
- `pytest -q`: 215 passed. Detector: only the accepted `cream-palette` finding.
- README screenshots refreshed from the compact UI at 1280x800.

## Risks

- Desktop controls are 36px, above the WCAG 2.5.8 24px minimum and below the earlier 44px
  target; coarse-pointer devices get 44px targets.
