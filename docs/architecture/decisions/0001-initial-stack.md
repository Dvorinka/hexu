# ADR 0001: initial TORQ stack

Status: accepted, 2026-12-03.

Decision: Go 1.27, Gin, pgx/v5, PostgreSQL 16, goose, React 19, Vite, TypeScript 5.9, Tailwind 4, TanStack Query, pnpm, OpenAPI-generated frontend types, Docker Compose.

Rationale: this is the smallest production-suitable stack already proven by KERN while preserving TORQ's independent domain. TypeScript 5.9 is pinned because `openapi-typescript` currently declares `typescript ^5.x`; TypeScript 7 breaks its compiler API usage.

Deviation: the tdvorak default mentions sqlc. TORQ currently follows KERN's explicit pgx/store pattern because it was inspected, understood, and is smaller for the initial dynamic schema. Revisit sqlc when dependency/scanning tables stabilize. This is not a permanent rejection.
