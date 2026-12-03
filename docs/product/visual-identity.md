# TORQ visual identity

## Design brief

TORQ is a self-hosted control plane for dependency intelligence. The interface
must feel like a precision instrument for operators who need evidence, not a
marketing dashboard and not a KERN reskin. The name suggests rotational force:
controlled pressure applied around a central fastener. Dependency graphs add a
second meaning: many small components held in relation to one center.

## Logo

The mark is a hexagonal fastener under controlled rotation:

- central hex nut: software supply-chain hardware;
- circular force arrow: torque, not a shield or generic checkmark;
- two satellite nodes tied into the center: dependency graph;
- open ring: the system is inspectable, not a black box.

The mark must remain legible at 20 px. It is geometric rather than illustrative.
The production source is `apps/web/public/favicon.svg`; the React version is
`TorqueMark` in `apps/web/src/components/layout.tsx`.

## Color system

| Token | Light | Dark | Use |
|---|---:|---:|---|
| mill | `#edf1ed` | `#071211` | application base |
| plate | `#f8faf6` | `#0d1a18` | raised panels |
| seam | `#cbd6d0` | `#243731` | structural borders |
| ink | `#10201d` | `#e5eee9` | primary text |
| dim | `#53665f` | `#9aaca3` | secondary text |
| torque | `#007d73` | `#39c9b8` | primary action / rotational force |
| brass | `#a96f22` | `#dfad4e` | attention and instrument marks |
| fault | `#b64234` | `#ef705f` | failures |
| current | `#315ddb` | `#78a0ff` | live work |

The palette deliberately avoids the previous cream/orange treatment and the
standard SaaS purple/blue gradient. Teal carries control and rotation; brass is
used sparingly like a calibration mark on metal.

## Typography

IBM Plex Sans is the interface voice because it is technical without becoming
sci-fi. IBM Plex Sans Condensed is reserved for large instrument numerals and
compact headings. IBM Plex Mono is reserved for commit SHAs, job types, file
paths, tokens and other machine data. Fonts are bundled through Fontsource;
TORQ does not depend on Google Fonts at runtime.

## Layout concept

The application is a control rail plus an instrument bench.

```text
┌────────────────────────────────────────────────────────────────────┐
│ TORQ mark  sections····················          state  user  menu │
├────────────────────────────────────────────────────────────────────┤
│ COMMAND DECK                                                       │
│ evidence statement      torque rotor / active work      attention  │
├────────────────────────────────────────────────────────────────────┤
│ count rail: projects │ connections │ queued │ running │ failures   │
├───────────────────────────────┬────────────────────────────────────┤
│ provider state                │ live jobs                          │
│                               │                                    │
└───────────────────────────────┴────────────────────────────────────┘
```

Content is left aligned. Tables are allowed to be dense, but each page keeps a
clear primary surface. Panels share a thin seam rather than floating card
shadows. Numbers line up through tabular figures. Motion is limited to one
subtle command-deck entrance and disabled under `prefers-reduced-motion`.

## Distinctiveness review

First-pass risks and corrections:

- Risk: another circular arrow logo would still feel generic. Correction: make
  the hex nut the visual anchor and integrate dependency nodes into the force
  ring.
- Risk: teal can become generic “security product” styling. Correction: pair it
  with milled neutral surfaces, brass calibration accents, condensed numerals,
  and exposed structural seams rather than glow effects.
- Risk: equal KPI cards read as a template. Correction: use a command deck and
  connected count rail; cards only appear where they represent separate tools.
- Risk: decorative motion distracts operators. Correction: no perpetual motion;
  only a restrained initial reveal and state changes.

## Interface copy principles

Use plain operator language. Say what is real: “No repositories imported”,
“Inventory not implemented”, “signature-verified only”. Never use fake urgency,
fake security scores, or scanner results that do not exist.
