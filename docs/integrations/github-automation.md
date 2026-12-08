# GitHub security automation

HEXU can open fix pull requests and tracking issues on GitHub repositories
through the connected GitHub App. This page covers when that happens, what
HEXU writes, and when it cleans up.

## Where findings live

A project's findings are the findings of its latest successful
`dependency-vulnerabilities` scan. HEXU does not keep a separate "open
finding" list on GitHub; the scan is the record.

A finding leaves the list when one of these happens:

- A newer scan no longer reports it: the dependency was upgraded or removed,
  or the advisory no longer covers the version (withdrawn, or its range was
  corrected).
- Someone records an OpenVEX assessment of `not_affected` or `fixed`. The
  finding stays in the scan but drops out of automation.

Scans run on push (when `scan_on_push` is enabled), on scan schedules, by hand,
and once a day for any project with automation enabled whose latest scan is
older than 24 hours. A new advisory against an unchanged dependency shows up at
the next scan, not before.

## What automation does after each scan

When a project's policy enables automatic PRs or issues, every finished scan
runs a reconcile:

1. **Sync.** HEXU reads each open PR and issue it manages. Merged or closed
   PRs are recorded and their `hexu/security/` or `hexu/deps/` branch is
   deleted. When the latest scan no longer contains any finding a PR or issue
   tracks, HEXU comments, closes it, and deletes the branch.
2. **Open PRs.** For findings at or above the policy's minimum effective
   severity (or CISA KEV findings), HEXU patches the manifest to the lowest
   fixed version and opens one PR per package, one per ecosystem with
   `grouping: ecosystem`, or one PR across all ecosystems with `grouping: all`.
   It respects `max_open_prs` and never enables automerge.
3. **Digest issue.** With `auto_issue_enabled`, HEXU keeps one digest issue
   per repository up to date.

Reconcile reads every finding of the latest scan, however many there are, so a
large project never has PRs or issues closed because findings fell off a page.
Unchanged status polls during periodic syncs preserve each item's `updated_at`
timestamp while advancing `last_synced_at`, so auto-close continues to trigger
after a resolving scan.

## Connection efficiency and completed-work cleanup

- **GitHub App token reuse.** HEXU caches parsed `*github.App` handles and their
  1-hour installation access tokens in memory per registered App credential
  generation, sharing a pooled HTTP transport across requests. Updating or
  removing a GitHub App invalidates its cache entry immediately.
- **No-op webhook filtering and sync deduplication.** Verified GitHub webhooks
  for unsupported events, non-default branch or tag pushes, non-close/reopen
  PR/issue actions, and bot or untrusted `issue_comment` deliveries are
  recorded as `ignored` without queuing `github.webhook.process` background
  jobs. Plain `connection.sync` jobs deduplicate when an active sync is already
  queued or running for that connection.
- **Completed-work pruning (`maintenance.cleanup`).** The scheduler leader
  queues hourly cleanup jobs that prune aged succeeded, cancelled, and old
  failed jobs (`PruneCompletedJobs`), terminal `webhook_deliveries`, and resolved
  (`merged`/`closed`) automation records in bounded batches while leaving
  `queued`, `running`, recent `failed`, and `open` records untouched.
  Administrators can trigger cleanup on demand from the Jobs page or via
  `POST /api/v1/jobs/cleanup`.

PR comments `@hexu rebase`, `@hexu close`, and `@hexu ignore` drive the same
lifecycle from GitHub, gated on the commenter's repository role.

## Disclosure

A tracking issue on a public repository tells anyone which unpatched
vulnerabilities a deployed application has. The policy's `disclosure` setting
decides how much detail HEXU writes to GitHub:

| `disclosure` | Public repository | Private repository |
| --- | --- | --- |
| `auto` (default) | confidential | full detail |
| `confidential` | confidential | confidential |
| `public` | full detail | full detail |

**Full detail** is the behavior above: PR titles and bodies name the
advisories, severities, and KEV or EPSS signals, labels include
`severity:*` and `kev`, and digest issues list the findings.

**Confidential** keeps that detail in HEXU:

- Fix PRs read as dependency bumps: `chore(deps): bump pkg from 1.2.3 to
  1.2.4`, on a `hexu/deps/` branch, with a neutral commit message. The body
  lists only package versions and a sign-in link to the HEXU project. Labels
  that mark a security fix (`security`, `kev`, `severity:*`) are dropped;
  your other labels stay.
- HEXU opens no GitHub issues. `POST /projects/{id}/automation/open-issue`
  returns `409 disclosure_confidential`.
- On the next sync or reconcile, HEXU rewrites what it wrote before the
  project became confidential:
  - HEXU issues, open or closed, are rewritten to a neutral note and closed.
  - HEXU PRs, open, closed, or merged, get neutral titles and bodies, and the
    security labels HEXU adds (`security`, `vulnerability`, `kev`,
    `severity:*`) are removed.
  - When auto PRs are on, an open PR on a `hexu/security/` branch is also
    closed and its branch deleted. The same reconcile reopens the update on a
    `hexu/deps/` branch with a neutral commit message. With auto PRs off, the
    PR stays open under its neutral title, and its branch name keeps the
    `hexu/security/` prefix.

  If HEXU cannot reach the repository through its GitHub App, reconcile
  reports `confidential redaction skipped` in its errors.

  Some detail cannot be rewritten through the API. GitHub keeps earlier titles
  and bodies in each item's edit history. A closed or merged PR still shows
  its commits and its head branch name. Commits that reached the default
  branch keep their messages, and so does the merge commit's reference to the
  branch. A repository admin can delete an issue to remove its history; HEXU's
  GitHub App permissions do not allow deleting issues, and only GitHub Support
  can delete a pull request.

The HEXU automation record behind each PR keeps the advisory IDs, maximum
severity, and finding fingerprints, so the control plane, the API, and the MCP
tools still show why every PR exists.

A residual signal remains: a version bump can be matched against public
advisories for that package. That is the same signal any dependency update
gives, and the advisories themselves are already public. Confidential mode
avoids announcing which ones apply, how severe they are, and which are
exploited.

Set the mode per project in the project's automation panel, with
`PUT /projects/{id}/automation/policy`, for all repositories with
`PUT /automation/policies/apply-all`, or with
`hexu automation apply-policy --disclosure confidential`.
`GET /projects/{id}/automation/policy` returns `effective_disclosure`, the mode
the policy resolves to for that repository.

## How agents see findings

Agents never need a GitHub issue to learn about a finding. The MCP server and
agent workers read findings, remediation plans, and automation records from
the authenticated HEXU API (`hexu_list_portfolio_findings`,
`hexu_list_project_findings`, `hexu_get_remediation_plan`,
`hexu_list_automation_items`). Confidential disclosure changes what HEXU
writes to GitHub, not what an authorized agent can read.

For alerts outside the console, use [notifications](notifications.md):
signed webhooks, Slack-compatible destinations, or email, filtered by project
and severity. They reach only the destinations you configure.
