# HEXU visual system

Date: 2026-12-15. Status: implemented in `apps/web` (`src/index.css`,
`src/components/ui.tsx`, `src/components/telemetry.tsx`), with Wave 4
additions tracked below.

## Direction

HEXU uses an information-dense control-plane visual system - "Quiet
Precision": layered `paper` (light) and `ink` (dark) surfaces, whisper-quiet
hairline borders, crisp typographic hierarchy, dot+text semantic indicators
(no pill soup), and zero gradients, glows, emojis, or synthetic data.

## Identity & Typography

- Mark: open hex-loop geometric emblem (`components/brand.tsx`,
  `public/favicon.svg`) with `IBM Plex Sans Variable` UI typography and
  `IBM Plex Mono` for hashes, digests, PURLs, versions, endpoints, and
  timestamps (`--font-sans`/`--font-mono` in `index.css`).
- Numerals: `.num` applies tabular alignment across metrics, counts,
  EPSS/CVSS values, attempts, and table columns.
- Headings: `h1` uses `text-wrap: balance` against orphaned wraps.

## Color & Theme Synchronization (`paper` / `ink`)

`index.css` defines two layered token sets on `[data-theme]`:

- `paper` (light, also `:root` default): `--bg #fafafa`, `--surface #ffffff`,
  `--text #0f1115`, cobalt `--accent #2563eb`, cyan `--signal #0891b2`,
  semantic `--ok`/`--warn`/`--err`/`--live`, per-severity tokens
  (`--sev-critical` .. `--sev-unknown`), `--shadow-sm`/`--shadow-md`,
  `--topbar` translucency.
- `ink` (dark): `--bg #09090b`, `--surface #111114`, `--text #f4f4f5`,
  `--accent #60a5fa`, `--signal #22d3ee`, with matching semantic/severity
  tokens tuned for AA on obsidian surfaces.

Theme boot (`public/theme.js`) and `useTheme()` (`ui.tsx`) persist the mode,
set `data-theme` on `<html>`, and sync `<meta name="theme-color">`. Native
`<select>` controls inherit the dark palette in `ink`;
`touch-action: manipulation` avoids mobile double-tap zoom delay.

## Layout & Navigation

Desktop uses a persistent grouped left rail (`components/layout.tsx`):
Operate (overview, scans, jobs, integrations, notifications), Inventory
(projects, dependencies, SBOM), Risk (vulnerabilities, intelligence,
updates), Automation (agents); footer pins Settings, operator identity, and
sign-out. The sticky topbar shows route context, an attention pill, the
`Cmd/Ctrl+K` command palette, and the theme toggle. Mobile collapses the
rail to a slide-over (`.rail-backdrop`, Escape/route-change dismissal);
`.skip-link` jumps focus to `<main>` and `overflow-x: clip` prevents
horizontal scroll.

## UI primitives (`components/ui.tsx`)

Shipped:

- `Button`/`ButtonLink`, `Input`, `PageHeader`, `Card`, `Stat`/`Stats`
  (metric rail with tone calibration bars), `Tag`/`StatusTag`
  (`statusTone`), `Notice`, `EmptyState`, `KV`, `Table<T>`, `Pager`,
  `Segmented`, `Loading`/`PageLoading` (Boneyard skeletons), `Time`,
  `CopyButton`, `cn`, `useTheme`.
- `SlideDrawer`: right-hand inspector (`role="dialog"`, `aria-modal`,
  Escape/backdrop close, body scroll lock) used for the Package Inspector
  on `/vulnerabilities` and the Match Inspector on `/intelligence`.

Wave 4 additions (target names; not yet in tree - tracked in TODO.md):

- `Field` (labelled control with hint/error), `FormGrid` (responsive form
  layout), `CheckRow` (checkbox + label row), `Disclosure` (progressive
  disclosure section), `Subpanel` (nested surface inside a card/drawer).
  Until they land, forms compose `Field`-equivalent label/control markup
  inline; do not document them as shipped components.

## Telemetry kit (`components/telemetry.tsx`)

Shipped:

- `EcosystemSpectrum` - clickable ecosystem distribution/filter (used on
  Overview and `/dependencies`).
- `EPSSMeter` - EPSS probability gauge on intelligence matches.
- `BlastRadiusBar` - affected-project reach on `/dependencies`.
- `RiskSpectrumBar` - severity spectrum on Overview.

Wave 4 additions (target names; not yet in tree):

- `FleetCapacityMeter` - HA worker pool capacity/demand from
  `GET /api/v1/fleet/status`.
- `ScanCadenceChart` - scan activity cadence.
- `LicenseBreakdownBar` - SPDX license totals from the dependency graph.

## Surfaces By Route

- Overview: instrument hero (PostureRing, LeverageMeter,
  `EcosystemSpectrum`, ActivityMosaic), server-grouped Priority Fix Queue
  (`GET /findings/packages`), Repository Risk Matrix
  (`GET /reports/portfolio`), tabbed Scans/Jobs feed, HA fleet footer.
- Vulnerabilities: URL-synced severity/ecosystem/exposure facets, 25/page
  server-grouped packages, sticky `.bulk-dock`, `SlideDrawer` Package
  Inspector with OpenVEX actions.
- Intelligence: Threat matches | Mirrors | Scoring policy tabs, signal
  filters (`All`, `KEV`, `High EPSS`, `Crit/High`), `EPSSMeter`,
  `SlideDrawer` Match Inspector with score breakdown.
- Dependencies: `EcosystemSpectrum` filter, vulnerable-only toggle,
  multi-mode sort, `BlastRadiusBar`.
- Operational routes (projects, scans, jobs, SBOM, updates): `.card-toolbar`
  filters and 25-row pagination so large repositories never sprawl.

Loading/feedback: `PageLoading` Boneyard skeletons; hover states scoped to
`@media (hover: hover) and (pointer: fine)`;
`@media (prefers-reduced-motion: reduce)` suppresses motion.
