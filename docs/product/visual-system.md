# TORQ visual system

Date: 2026-12-04. Status: implemented in `apps/web`.

## Direction

TORQ is an operator console for software supply-chain evidence. The interface is intentionally informational: monochrome structure, compact controls, dense tables, sentence-case navigation, and explicit implementation state. KERN and Vercel are reference points for clarity and operational discipline only; TORQ does not copy their marks, layouts, or brand assets.

The design spends its visual risk in one place: the evidence pipeline on the overview. Navigation, panels, forms, and tables stay quiet so scan and inventory evidence remains the focus.

## Logo

The TORQ mark is a geometric Q:

- the open circular loop represents a dependency cycle under control;
- the diagonal tail is the torque vector;
- the rotated central pivot is the fixed point around which force is applied.

The production mark adds two dependency nodes locked into the loop. The lower-right node emits the torque lever; the rotated square pivot is the controlled center. It replaces the earlier hex-nut/gear-like direction. Do not add teeth, wrenches, shields, triangles, or generic orbit clipart. The mark must remain readable at favicon size and uses ink for structure with cobalt for torque and pivot. Canonical assets live in `docs/brand/`.

## Color

Light theme:

- page graphite: `#edf0f3`
- panel: `#fbfcfd`
- panel inset: `#f3f5f7`
- hairline: `#dbe0e7`
- primary ink: `#10141a`
- torque signal: `#008ca3`
- live blue: `#2954d8`
- fault red: `#c43d33`

Dark theme inverts the graphite structure while preserving the same meaning. Cyan is reserved for brand/evidence motion, blue for live work, red for failure, amber for warning/attention. Color never decorates cards independently of meaning.

## Typography

- Display and interface: IBM Plex Sans Variable, self-hosted through Fontsource.
- Machine data, identifiers, digests, paths, versions, and compact status: IBM Plex Mono, self-hosted through Fontsource.

Headings use tight negative tracking. Body copy stays small enough for operational density without becoming unreadable. Labels use sentence case, not tracked uppercase.

## Layout

Desktop uses a persistent left rail grouped by operator intent:

1. Operate: overview, jobs, integrations.
2. Inventory: projects, dependencies, SBOM.
3. Risk: vulnerabilities, intelligence, updates.
4. Automation: agents.
5. Settings and operator identity pinned at the bottom.

A narrow top bar provides context, attention count, theme switching, and sign-out. Mobile collapses the rail into a bounded menu while preserving the same grouping.

Panels use hairline borders, small radius, and restrained shadow. Tables are first-class surfaces rather than content hidden inside oversized cards. Empty states explain what evidence is missing and how it becomes available.

## Product rules

- Scanner, intelligence, remediation, and agent surfaces must explicitly say planned/contracted until real data exists.
- Metrics must be derived from API state; never use illustrative counts.
- The overview may describe implementation state because that is product truth, but must not present it as scan evidence.
- Motion is limited to loading/state feedback. No decorative autoplaying hero animation.
- Desktop and mobile verification are mandatory for visual milestones.
