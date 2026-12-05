# Notifications

HEXU sends terminal scan events (`scan.succeeded`, `scan.failed`) to webhook
destinations. Delivery is **at-least-once**: receivers should deduplicate on the
`X-Hexu-Delivery` header.

## Flow

1. A database trigger on `scan_requests` enqueues one deduplicated
   `notification.scan_event` job per terminal transition.
2. The job matches enabled rules (project, scan type, event, minimum severity;
   empty lists match everything) and creates one immutable delivery per
   destination, plus a `notification.deliver` job.
3. Each attempt is recorded in `notification_delivery_attempts` (append-only).
   2xx succeeds; 408/409/425/429/5xx and transport errors retry with backoff
   5s, 10s, 20s, 40s (cap 5 min, 5 attempts); other 4xx and redirects fail
   permanently.

## Destination policy (SSRF)

- Remote endpoints must be HTTPS. HTTP is accepted only for localhost and
  private IPs (development).
- Credentials in URLs, fragments, cloud metadata hosts, link-local, multicast
  and unspecified addresses are always refused, including after DNS resolution.
- Redirects are never followed.
- The API returns only scheme and host of a URL (`url_display`); Slack-style
  URLs are bearer credentials, so the full URL is stored AES-256-GCM encrypted
  (`HEXU_SECRET_KEY`) and decrypted only at delivery time.

## Signed JSON (`generic`)

Headers: `X-Hexu-Event`, `X-Hexu-Delivery`, `X-Hexu-Timestamp`,
`X-Hexu-Body-SHA256`, `X-Hexu-Signature: v1=<hex>`.

    message   = "v1\n" + unix_timestamp + "\n" + sha256_hex(body) + "\n" + body
    signature = hex(HMAC_SHA256(signing_secret, message))

Reject timestamps older than five minutes and compare in constant time. The
`whsec_...` secret is returned once on create or `rotate_secret`.

## API

`GET/POST /api/v1/notifications/destinations`, `PUT/DELETE .../destinations/{id}`,
`POST .../destinations/{id}/test`, `GET/POST /rules`, `PUT/DELETE /rules/{id}`,
`GET /deliveries`. Writes require an admin-scoped credential.

## Verification

`internal/notifications` unit tests, `TestScanNotificationLaneEndToEnd`
(`just backend-dbtest`), and `scripts/verify_notifications.py` (live API:
retry with signature check, permanent failure, trigger fan-out, severity floor).
