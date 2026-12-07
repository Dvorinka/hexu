# HEXU visual system

Date: 2026-12-07. Status: implemented in `apps/web`.

## Direction

HEXU uses an information-dense control-plane visual system modeled as a precision mechanical supply-chain instrument (`docs/product/visual-identity.md`): warm technical paper light mode (`#f5f4ef`) and obsidian dark ink mode (`#0b0c0e`), restrained hairline rules, cobalt control focus, cyan signal accents, and zero gradients, glows, emojis, or synthetic data.

## Identity & Typography

- Mark: open hex-loop geometric emblem (`components/brand.tsx`, `public/favicon.svg`) paired with `IBM Plex Sans Variable` UI typography and `IBM Plex Mono` for hashes, digests, PURLs, versions, endpoints, and operational timestamps.
- Numerals: `.num` applies tabular numeric alignment across metrics, finding counts, EPSS/CVSS values, job attempts, and table columns.
- Headings: `h1` uses `text-wrap: balance` to prevent orphaned single-word wraps across desktop and mobile headers.

## Color & Theme Synchronization

Two semantic themes (`paper` light and `ink` dark) maintain WCAG AA contrast including muted secondary text (`--text-3`):

- `paper` (light): `#f5f4ef` canvas, `#fcfbf8` surface, `#2754e6` cobalt control accent, `#0b7a8f` telemetry signal.
- `ink` (dark): `#0b0c0e` canvas, `#111317` surface, `#7a9cff` cobalt accent, `#47c5e8` telemetry signal.
- Theme boot (`public/theme.js`) and `useTheme()` (`components/ui.tsx`) persist the selected theme, update `data-theme` on `<html>`, and synchronize `<meta name="theme-color">` (`#f5f4ef` / `#0b0c0e`).
- Native `<select>` controls inherit dark palette styling in `ink` mode, and `touch-action: manipulation` prevents mobile double-tap zoom latency.

## Layout & Navigation

Desktop uses a persistent grouped left rail (`components/layout.tsx`) organized by operator intent:

1. `Operate`: overview (`/`), scans (`/scans`), jobs (`/jobs`), integrations (`/integrations`), notifications (`/notifications`).
2. `Inventory`: projects (`/projects`), dependencies (`/dependencies`), SBOM (`/sbom`).
3. `Risk`: vulnerabilities (`/vulnerabilities`), intelligence (`/intelligence`), updates (`/updates`).
4. `Automation`: agents (`/agents`).
5. Footer pinned at the bottom: `Settings` (`/settings`), authenticated operator identity, and sign-out action.

Additional shell behavior:

- Sticky utility topbar displays current route context, attention pill, command palette (`Cmd/Ctrl+K`), and theme toggle.
- Mobile viewports (`<= 1024px` / `<= 900px`) collapse the rail into a slide-over drawer with `.rail-backdrop` and Escape / route-change dismissal.
- `.skip-link` jumps keyboard/screen-reader focus straight to `<main>`, and horizontal overflow is prevented with `overflow-x: clip`.

## Surfaces, Telemetry & Large-Data Controls

- Precision Metric Rail: `<Stats>` renders as a single unified instrument strip with hairline dividers, uppercase tracked labels, tabular numerals, and `2px` top tone calibration bars across secondary routes.
- Overview (`routes/overview.tsx`): 3-zone command console led by a drafted `.instrument-hero` grid containing the hexagonal calibrated `PostureRing`, remediation `LeverageMeter`, clickable `EcosystemSpectrum`, 14-day UTC `ActivityMosaic`, server-grouped Priority Fix Queue (`GET /findings/packages`), searchable/expandable Repository Risk Matrix (`GET /reports/portfolio`), EPSS threat signal, tabbed Scans/Jobs feed, and compact HA fleet footer.
- Vulnerabilities (`routes/vulnerabilities.tsx`): Workbench severity/ecosystem facet filters synced via URL query params, `.card-toolbar` control bar, compact 6-column server-grouped package pagination (`25` per page via `GET /findings/packages`), sticky `.bulk-dock` for grouped PR actions, and a right-hand `SlideDrawer` Package Inspector displaying full PURL metadata, safe upgrade targets, advisories (`data-testid="group-advisories-*"`), and inline OpenVEX assessments.
- Intelligence (`routes/intelligence.tsx`): 3-tab workspace placing prioritized threat matches above the fold (`Threat matches` | `Mirrors` | `Scoring policy`) with server-side signal filtering (`All`, `KEV`, `High EPSS`, `Crit/High`), full-index facet counts, `25` per page zero-overflow 4-column table, `score-gauge` bars, `EPSSMeter` visualizations, and a right-hand `SlideDrawer` Match Inspector (`testId="match-inspector-drawer"`) exposing complete score breakdown and matched source evidence.
- Dependencies (`routes/dependencies.tsx`): Server-side `EcosystemSpectrum` filter across all 7 supported ecosystems (`npm`, `golang`, `cargo`, `pypi`, `maven`, `gem`, `composer`), `Vulnerable only` toggle, multi-mode sort, `25` per page pagination, and `BlastRadiusBar` with direct project and vulnerability links.
- Tabbed Operational Routes: `project-detail.tsx`, `scans.tsx`, `jobs.tsx`, `sbom.tsx`, and `updates.tsx` use clean `.card-toolbar` filters, `25`-row server/client pagination, and focused workspace tabs so large repositories never sprawl into multi-thousand-pixel vertical walls.
- Loading & Feedback: `<PageLoading />` renders `.bones-page` Boneyard skeleton geometry; hover states stay scoped behind `@media (hover: hover) and (pointer: fine)`; `@media (prefers-reduced-motion: reduce)` suppresses motion.
