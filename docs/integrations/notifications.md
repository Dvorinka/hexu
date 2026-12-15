# Notifications

HEXU sends terminal scan events (`scan.succeeded`, `scan.failed`) and test
events (`notification.test`) to webhook destinations. Delivery is
**at-least-once**: receivers should deduplicate on the `X-Hexu-Delivery`
header. Implementation: `internal/notifications` +
`internal/api/handlers_notifications.go`; destinations/rules API under
`/api/v1/notifications/*` (writes require an admin-scoped credential).

## Modes

| Mode (`mode`) | Transport | Notes |
| --- | --- | --- |
| `generic` | Signed JSON webhook (HTTPS) | Default. HMAC-SHA256 signature headers below. |
| `slack` | Slack incoming webhook URL | Slack-compatible payload shape (`channel`/`text`-style blocks); the URL itself is a bearer credential and is stored AES-256-GCM encrypted. |
| `email` | SMTP / STARTTLS / SMTPS (`internal/notifications/email.go`) | 1-10 recipients; remote relays must use STARTTLS or SMTPS; `tls_mode` one of `starttls`, `smtps`, `none` (none only for private/network-trusted relays). Username required when a password is set. |

## Flow

1. A database trigger on `scan_requests` enqueues one deduplicated
   `notification.scan_event` job per terminal transition (migration `0011`).
2. The job matches enabled rules (project, scan type, event, minimum
   severity; empty lists match everything) and creates one immutable
   delivery per destination, plus a `notification.deliver` job.
3. Each attempt is recorded in `notification_delivery_attempts`
   (append-only). 2xx succeeds; 408/409/425/429/5xx and transport errors
   retry with backoff 5s, 10s, 20s, 40s (cap 5 min, 5 attempts); other 4xx
   and redirects fail permanently (`URLPolicyError` is never retried).
4. Payloads are bounded: max 32 KiB request body, max 64 KiB response body
   read. HEXU does not follow webhook redirects.

## Destination policy (SSRF)

Enforced in `internal/notifications/notifications.go` and `email.go`
before and after DNS resolution:

- Remote webhook endpoints must be HTTPS; HTTP is accepted only for
  localhost/private IPs (development).
- Credentials in URLs, fragments, cloud metadata hosts
  (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`,
  `metadata.google.internal` and suffixes), link-local (except private-dev
  rules), multicast, and unspecified addresses are refused - including
  after DNS resolution returns them.
- CGNAT (`100.64.0.0/10`) and other non-global ranges are refused for
  remote destinations unless the destination is explicitly private-dev.
- Redirects are never followed.
- SMTP: host must be a bare hostname/IP; remote destinations must use
  STARTTLS or SMTPS; control characters in credentials are rejected; the
  server must advertise STARTTLS when `tls_mode=starttls`.
- The API returns only scheme and host of a URL (`url_display`); Slack-style
  URLs are bearer credentials, so the full URL is stored AES-256-GCM
  encrypted (`HEXU_SECRET_KEY`, migration `0012`) and decrypted only at
  delivery time.

## Signed JSON (`generic`)

Headers: `X-Hexu-Event`, `X-Hexu-Delivery`, `X-Hexu-Timestamp`,
`X-Hexu-Body-SHA256`, `X-Hexu-Signature: v1=<hex>`.

    message   = "v1\n" + unix_timestamp + "\n" + sha256_hex(body) + "\n" + body
    signature = hex(HMAC_SHA256(signing_secret, message))

Reject timestamps older than five minutes and compare in constant time. The
`whsec_...` secret is returned once on create or `rotate_secret`.

## API

`GET/POST /api/v1/notifications/destinations`,
`PUT/DELETE .../destinations/{id}`, `POST .../destinations/{id}/test`,
`GET/POST /rules`, `PUT/DELETE /rules/{id}`, `GET /deliveries`. Writes
require an admin-scoped credential. Malformed jobs and jobs whose
scan/project/delivery target disappeared are cancelled instead of
consuming retries.

## Verification

`internal/notifications` unit tests, `TestScanNotificationLaneEndToEnd`
(`just backend-dbtest`), and `scripts/verify_notifications.py` (live API:
retry with signature check, permanent failure, trigger fan-out, severity
floor).

Phase 8 adds PagerDuty/Discord/Teams/Linear/Jira adapters and
event-driven alerts (KEV, `MAL-*`, expiring risk acceptances, SLA
breaches, digests); see [docs/product/roadmap.md](../product/roadmap.md).
