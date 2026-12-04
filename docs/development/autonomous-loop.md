# HEXU autonomous implementation loop

This document is the operating contract for scheduled and delegated agents.
It is intentionally self-contained because T3 child threads and scheduled
runs do not inherit chat history.

## Non-negotiables

- Work only in `/home/tdvorak/Desktop/PROG+HTML/HEXU` unless reading a reference.
- Do not push. Create local branches and local commits only.
- Do not create a remote, delete data, reset the database, force-push, or rewrite history.
- No fake repository connections, scan results, dependency data, intelligence data, or dead actions.
- KERN is a pattern source only, never a HEXU runtime dependency.
- Scanner and updater execution must be isolated from `hexu-api` before running untrusted repository or package code.
- Keep HEXU open source and self-hostable. Paid APIs and AI providers are optional adapters only.
- Every schema change uses a new goose migration. Never edit an applied migration.
- Every commit includes `Authored By: TDvorak <info@tdvorak.dev>` above co-author trailers.
- Never commit secrets, tokens, cookies, or real private repository content.

## Loop

1. Read, in this order:
   - `AGENTS.md`
   - `HANDOFF.md`
   - `docs/product/roadmap.md`
   - `docs/development/execution-state.json`
   - `TODO.md`
   - this file
2. Claim the loop with `scripts/autonomy-lock acquire`.
   - If it prints `busy`, inspect `scripts/autonomy-lock status`; do not start parallel writes.
   - If the lock is stale, the script may safely clear only its own lock directory.
3. Inspect `git status --short --branch` and `git log -5 --oneline`.
4. If the worktree has unrelated uncommitted changes, preserve them. Do not revert user or other-agent work.
5. Pick the highest-priority `pending` item in `execution-state.json`; prefer the smallest coherent vertical slice.
   - If an item is marked `in_progress`, first determine whether the previous agent left valid partial work. Finish or repair it before starting another item.
   - Do not jump to intelligence, agents, or Renovate orchestration before inventory and scanner foundations exist.
6. Create a local branch named `agent/<task-id>-<yyyymmdd>` unless already on the correct agent branch.
7. Implement the slice completely:
   - backend and schema where needed;
   - OpenAPI contract and generated TypeScript types when API shape changes;
   - UI surface when the feature is operator-visible;
   - focused tests for non-trivial logic;
   - docs updates in the same change.
8. Run `./scripts/verify` after meaningful changes. For runtime-affecting milestones also run `./scripts/verify --runtime`.
9. If verification fails, diagnose and fix the root cause. Do not mark the task complete with red checks.
10. Browser-verify UI-visible changes with T3 preview tools when available, at desktop and mobile widths. Fix layout defects rather than merely noting them.
11. Update `docs/development/execution-state.json`, `TODO.md`, and `HANDOFF.md` before committing.
12. Commit the validated slice locally. Merge the agent branch back into `main` locally only when the branch is complete and verified.
13. Release the loop with `scripts/autonomy-lock release`.
14. If interrupted by a model, usage, or tool limit, leave the worktree and ledger truthful. The next 30-minute scheduled run resumes from repository state.

## Agent concurrency

At most one delegated child implementation agent may be active at a time. The
parent or scheduled run must not start another delegate while one is working.
Scheduled runs are serialized for writes by `scripts/autonomy-lock`; if a
delegated lane is active, the scheduled run may inspect and document state but
must not spawn parallel write lanes. Prefer doing small fixes inline rather
than spending another agent lane.

## Priority doctrine

Dependency inventory comes before vulnerability posture. Real repository file
inventory comes before scanner adapters. Scanner provenance comes before
normalization claims. Explainable prioritization comes before remediation.
Approval gates and audit evidence come before any write action against a
repository.

## Visual identity doctrine

HEXU is not a KERN reskin. Its interface should feel like a precision control
room for software supply chains: dense enough for operators, calm enough for
long triage sessions, and visually tied to torque, rotation, dependency graphs,
and controlled mechanical force. Do not use generic SaaS-purple gradients,
cartoon shields, or copy-pasted dashboard card grids without hierarchy.

## Stop conditions

Stop and document `blocked_user` in the ledger only when a decision genuinely
requires the user: production secrets, public product positioning, legal
acceptance of a copyleft boundary, or destructive migration of real data.
Implementation uncertainty is not a user blocker; choose the conservative
self-hosted default and continue.
