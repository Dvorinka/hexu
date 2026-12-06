# HEXU visual system

Date: 2026-12-06. Status: implemented in `apps/web`.

## Direction

HEXU uses an information-dense control-plane visual system modeled after sharp technical consoles (KERN / Vercel style): restrained hairline borders, high-contrast neutral surfaces, cobalt operational focus, and cyan signal accents without decorative chrome, SaaS fluff, or fake data.

## Identity & Typography

- Mark: open hex-loop geometric emblem (`components/brand.tsx`, `public/favicon.svg`) paired with `IBM Plex Sans Variable` UI typography and `IBM Plex Mono` for hashes, digests, PURLs, versions, endpoints, and operational timestamps.
- Numerals: `.num` applies tabular numeric alignment across metrics, finding counts, EPSS/CVSS values, job attempts, and table columns.
- Headings: `h1` uses `text-wrap: balance` to prevent orphaned single-word wraps across desktop and mobile headers.

## Color & Theme Synchronization

Two semantic themes (`paper` light and `ink` dark) maintain WCAG AA contrast including muted secondary text (`--text-3`):

- `paper` (light): `#f4f5f7` page background, `#2151e0` cobalt accent, `#0b7f96` control signal.
- `ink` (dark): `#0b0d10` page background, `#6d95ff` cobalt accent, `#38bdf8` control signal.
- Theme boot (`public/theme.js`) and `useTheme()` (`components/ui.tsx`) persist the selected theme, update `data-theme` on `<html>`, and synchronize `<meta name="theme-color">` (`#f4f5f7` / `#0b0d10`).
- Native `<select>` controls inherit dark palette styling in `ink` mode, and `touch-action: manipulation` prevents mobile double-tap zoom latency.

## Layout & Navigation

Desktop uses a persistent grouped left rail (`components/layout.tsx`) organized by operator intent:

1. `Operate`: overview (`/`), jobs (`/jobs`), integrations (`/integrations`).
2. `Inventory`: projects (`/projects`), dependencies (`/dependencies`), SBOM (`/sbom`).
3. `Risk`: vulnerabilities (`/vulnerabilities`), intelligence (`/intelligence`), updates (`/updates`).
4. `Automation`: agents (`/agents`).
5. Footer pinned at the bottom: `Settings` (`/settings`), authenticated operator identity, and sign-out action.

Additional shell behavior:

- Sticky utility topbar displays current route context, live active job count badge, and theme toggle.
- Mobile viewports (`<= 900px`) collapse the rail into a slide-over drawer with `.rail-backdrop` and Escape / route-change dismissal.
- `.skip-link` jumps keyboard/screen-reader focus straight to `<main>`, and horizontal overflow is prevented with `overflow-x: clip`.

## Surfaces, States & Polish

- Overview (`routes/overview.tsx`): Optical Atelier telemetry workbench featuring concentric SVG `PostureRing`, proportional `RiskSpectrumBar`, live 14-day UTC `ActivityMosaic` histogram (`GET /scan-requests`), HA `FleetCapacityMeter` (`GET /fleet/status`), 5-stage horizontal evidence pipeline (`.pipeline`), sortable Repository Security Matrix (`GET /reports/portfolio`), policy-scored Prioritized Threat Intelligence card, and an honest capability ledger matching `docs/development/execution-state.json`.
- Projects (`routes/projects.tsx`): `<Segmented>` posture filters (`All`, `Scanned`, `Unscanned`, `Findings`, `Archived`) paired with inline `RiskSpectrumBar` indicators per repository.
- Command Palette (`components/command-palette.tsx`): Global `Cmd/Ctrl+K` quick-jump modal filtering control-plane routes, live repositories, and theme switching (`Escape` / arrow keys / `Enter`).
- Data displays: `<Table>` stacks into labeled key/value rows on small screens; `.figures` renders auto-fit 1px-hairline stat grids; `.diff-grid` and `.diff-section` structure baseline vs candidate dependency comparisons.
- Loading & Feedback: `<PageLoading />` renders `.bones-page` Boneyard skeleton geometry; non-error `<Notice>` banners announce updates via `aria-live="polite"`; secrets and signing keys expose `CopyButton` with explicit feedback; destructive disconnects/revokes require confirmation.
- Motion & Hover: hover styles are scoped inside `@media (hover: hover) and (pointer: fine)` to avoid sticky touch highlights, and `@media (prefers-reduced-motion: reduce)` zeroes transitions.

## Product Rules

- No fake scan results, fake repository connections, synthetic counts, emoji UI markers, or dead action buttons.
- Partial/planned routes (`routes/planned.tsx`) describe exact implementation boundaries cleanly with links to live routes.
