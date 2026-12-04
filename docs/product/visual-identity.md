# HEXU visual identity

HEXU is a control plane for dependency evidence. The identity should feel
mechanical, exact, and calm — closer to a precision instrument than to a
security badge.

## Mark

The mark is an open hexagonal dependency loop:

- five restrained hexagon sides represent connected dependency structure;
- the open right side becomes a cobalt torque lever, representing controlled
  remediation force;
- two ink nodes represent dependencies pinned into the system;
- the rotated square pivot is the control-plane center.

It deliberately avoids shields, checkmarks, gears, padlocks, scanning reticles,
and generic orbit clipart. Canonical SVG assets live in `docs/brand/`; the
inline application implementation is `TorqueMark` in
`apps/web/src/components/brand.tsx`.

## Color

| Role | Light | Dark | Use |
| --- | --- | --- | --- |
| ink | `#111113` | `#f4f4f5` | primary text and loop structure |
| cobalt | `#2754e6` | `#7a9cff` | control action, pivot, torque lever |
| paper | `#f6f5f1` | `#0c0c0d` | application surface |
| evidence green | `#14704a` | `#63d99d` | verified / clean evidence |
| attention amber | `#9a6200` | `#e2b45d` | degraded or pending state |
| critical red | `#a83232` | `#ef7777` | vulnerability or failure |

Cobalt is reserved for action and control. Evidence colors communicate state;
they are not decoration.

## Typography

IBM Plex Sans is the interface typeface. IBM Plex Mono is used for identifiers,
versions, digests, endpoint paths, evidence metadata, and compact operational
values. Do not substitute a geometric startup font; HEXU should read as an
operator console, not a landing-page template.

## Interface principles

1. Dense but legible operational layouts.
2. Real state over optimistic empty illustration.
3. Tables and evidence before marketing cards.
4. No gradients, glows, glass panels, floating blobs, or stock security art.
5. Motion only for state transitions; never as ornament.
6. Mobile layouts preserve the same information hierarchy rather than hiding it.
