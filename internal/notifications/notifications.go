// Package notifications implements webhook endpoint policy, payload shaping,
// signing, rule matching, and deterministic retry classification. It performs
// no shell execution and contains no scanner logic.
package notifications

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	EventScanSucceeded = "scan.succeeded"
	EventScanFailed    = "scan.failed"
	EventTest          = "notification.test"

	// Event-driven alert events evaluated by notification sweeps.
	EventIntelKEVMatched        = "intel.kev_matched"
	EventIntelMaliciousDetected = "intel.malicious_detected"
	EventRiskAcceptanceExpiring = "risk_acceptance.expiring"
	EventPolicySLABreached      = "policy.sla_breached"
	EventDigestSummary          = "digest.summary"

	ModeGeneric = "generic"
	ModeSlack   = "slack"
	ModeEmail   = "email"

	MaxPayloadBytes  = 32 * 1024
	MaxResponseBytes = 64 * 1024
)

var (
	errURLPolicy = errors.New("webhook url policy violation")
	cgnatPrefix  = netip.MustParsePrefix("100.64.0.0/10")
	awsIMDSv6    = netip.MustParseAddr("fd00:ec2::254")
	alibabaIMDS  = netip.MustParseAddr("100.100.100.200")
)

// URLPolicyError marks validation failures that must not be retried.
type URLPolicyError struct{ Reason string }

func (e *URLPolicyError) Error() string { return errURLPolicy.Error() + ": " + e.Reason }
func (e *URLPolicyError) Unwrap() error { return errURLPolicy }

func metadataHost(host string) bool {
	host = strings.Trim(strings.TrimSuffix(strings.ToLower(host), "."), "[]")
	return host == "169.254.169.254" ||
		host == "fd00:ec2::254" ||
		host == "100.100.100.200" ||
		host == "metadata.google.internal" ||
		strings.HasSuffix(host, ".metadata.google.internal") ||
		host == "metadata.goog" ||
		host == "metadata" ||
		host == "instance-data"
}

func parseIP(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func forbiddenIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr == awsIMDSv6 || addr == alibabaIMDS
}

func privateIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || cgnatPrefix.Contains(addr)
}

// ValidateWebhookURL enforces HEXU's SSRF-resistant destination policy.
// Remote endpoints must be HTTPS. HTTP is allowed only for explicit loopback,
// localhost, or private-IP development endpoints. Link-local and metadata
// endpoints are always rejected, including when reached through DNS.
func ValidateWebhookURL(raw string) (*url.URL, bool, error) {
	if len(raw) == 0 || len(raw) > 2048 || strings.ContainsAny(raw, "\x00\r\n\t ") {
		return nil, false, &URLPolicyError{Reason: "url must be one bounded line without whitespace"}
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Hostname() == "" {
		return nil, false, &URLPolicyError{Reason: "url must be absolute and include a host"}
	}
	if u.User != nil {
		return nil, false, &URLPolicyError{Reason: "url must not contain embedded credentials"}
	}
	if u.Fragment != "" {
		return nil, false, &URLPolicyError{Reason: "url fragments are not allowed"}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, false, &URLPolicyError{Reason: "only http and https webhook urls are supported"}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if metadataHost(host) {
		return nil, false, &URLPolicyError{Reason: "cloud metadata endpoints are blocked"}
	}
	local := host == "localhost" || strings.HasSuffix(host, ".localhost")
	if addr, isIP := parseIP(host); isIP {
		if forbiddenIP(addr) {
			return nil, false, &URLPolicyError{Reason: "link-local, multicast, and unspecified addresses are blocked"}
		}
		local = local || privateIP(addr)
		if !local {
			return nil, false, &URLPolicyError{Reason: "remote webhook IP literals are allowed only for private development networks"}
		}
	}
	if scheme == "http" && !local {
		return nil, false, &URLPolicyError{Reason: "remote webhook endpoints must use https"}
	}
	return u, local, nil
}

func validateResolvedIP(addr netip.Addr, allowPrivate bool) error {
	if forbiddenIP(addr) {
		return &URLPolicyError{Reason: "resolved link-local, multicast, or unspecified address is blocked"}
	}
	if privateIP(addr) && !allowPrivate {
		return &URLPolicyError{Reason: "remote hostname resolves to a private or loopback address"}
	}
	return nil
}

// HTTPClient returns a redirectless client whose dial path revalidates DNS
// results. Redirects are intentionally not followed because a redirect can
// otherwise escape the validated destination origin.
func HTTPClient(timeout time.Duration, allowPrivate bool) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("webhook host resolved no addresses")
			}
			var lastErr error
			for _, ip := range ips {
				addr, ok := netip.AddrFromSlice(ip)
				if !ok {
					continue
				}
				if err := validateResolvedIP(addr.Unmap(), allowPrivate); err != nil {
					return nil, err
				}
			}
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          16,
	}
	return &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// BodyDigest is the lowercase hex SHA-256 digest sent in X-Hexu-Body-SHA256.
func BodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// Sign computes the generic webhook signature. Receivers verify:
//
//	message = "v1\n" + decimal_unix_timestamp + "\n" + lowercase_hex_sha256(body) + "\n" + raw_body
//	expected = lowercase_hex_hmac_sha256(signing_secret, message)
//	header X-Hexu-Signature = "v1=" + expected
//
// The timestamp is also sent in X-Hexu-Timestamp and the digest in
// X-Hexu-Body-SHA256. Receivers should reject old timestamps (five minutes is
// a sensible default) and compare hexadecimal digests in constant time.
func Sign(secret string, timestamp time.Time, body []byte) string {
	message := []byte("v1\n" + strconv.FormatInt(timestamp.Unix(), 10) + "\n" + BodyDigest(body) + "\n")
	message = append(message, body...)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(message)
	return hex.EncodeToString(mac.Sum(nil))
}

func severityRank(severity string) int {
	switch severity {
	case "critical":
		return 4
	case "error":
		return 3
	case "warning":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

// EventForScanStatus maps terminal scan states to notification metadata.
func EventForScanStatus(status string) (eventType, severity string, ok bool) {
	switch status {
	case "succeeded":
		return EventScanSucceeded, "info", true
	case "failed":
		return EventScanFailed, "error", true
	default:
		return "", "", false
	}
}

// RuleMatches applies project, scan-type, event, and minimum-severity filters.
// Empty scan_types or events arrays mean all values in their dimension.
func RuleMatches(projectID, ruleProjectID *uuid.UUID, scanTypes, events []string, minSeverity, scanType, eventType, severity string) bool {
	if ruleProjectID != nil && (projectID == nil || *ruleProjectID != *projectID) {
		return false
	}
	if len(scanTypes) > 0 {
		found := false
		for _, candidate := range scanTypes {
			if candidate == scanType {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(events) > 0 {
		found := false
		for _, candidate := range events {
			if candidate == eventType {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return severityRank(severity) >= severityRank(minSeverity)
}

// RetryDelay is deterministic exponential backoff: 5s, 10s, 20s, 40s, then a
// five-minute ceiling. The completed attempt number is the input.
func RetryDelay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := 5 * time.Second
	for i := 1; i < attempt; i++ {
		delay *= 2
		if delay >= 5*time.Minute {
			return 5 * time.Minute
		}
	}
	return delay
}

// RetryableHTTPStatus classifies transport results. 2xx succeeds; bounded
// transient statuses retry; redirects and other 4xx fail permanently because
// HEXU does not follow webhook redirects.
func RetryableHTTPStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusConflict || status == http.StatusTooEarly || status == http.StatusTooManyRequests || status >= 500
}

// AlertContext carries the secret-free detail of one event-driven alert
// (KEV match, malicious package, expiring risk acceptance, SLA breach, or
// posture digest). All fields are optional; adapters render what is present.
type AlertContext struct {
	VulnerabilityID string         `json:"vulnerability_id,omitempty"`
	PackageName     string         `json:"package_name,omitempty"`
	PackagePURL     string         `json:"package_purl,omitempty"`
	SourcePath      string         `json:"source_path,omitempty"`
	Summary         string         `json:"summary,omitempty"`
	Title           string         `json:"title,omitempty"`
	KEV             bool           `json:"kev_exploited,omitempty"`
	ExpiresAt       *time.Time     `json:"expires_at,omitempty"`
	Counts          map[string]int `json:"counts,omitempty"`
}

// ScanContext is the secret-free scan metadata embedded in a notification.
type ScanContext struct {
	ScanRequestID uuid.UUID     `json:"scan_request_id"`
	ProjectID     uuid.UUID     `json:"project_id"`
	ProjectName   string        `json:"project_name"`
	RepoFullName  string        `json:"repo_full_name"`
	ScanType      string        `json:"scan_type"`
	Status        string        `json:"status"`
	OccurredAt    time.Time     `json:"occurred_at"`
	Alert         *AlertContext `json:"alert,omitempty"`
}

// BuildPayload returns the immutable body for one destination mode. Generic
// payloads are machine-oriented JSON. Slack payloads use the incoming-webhook
// compatible text field plus one context block.
func BuildPayload(mode, eventType, severity string, scan *ScanContext, destinationName string, occurredAt time.Time) ([]byte, error) {
	if IsAdapterMode(mode) {
		return buildAdapterPayload(mode, eventType, severity, scan, destinationName, occurredAt)
	}
	if mode == ModeSlack {
		title := "HEXU test notification"
		detail := "destination " + destinationName + " is configured"
		if scan != nil && scan.Alert != nil {
			title, detail = alertTitleDetail(eventType, severity, scan, destinationName, occurredAt)
		} else if scan != nil {
			title = "HEXU scan " + scan.Status + ": " + scan.RepoFullName
			detail = scan.ScanType + " scan " + scan.ScanRequestID.String()
		}
		return json.Marshal(map[string]any{
			"text": title + " — " + detail,
			"blocks": []any{
				map[string]any{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": "*" + title + "*\n" + detail}},
				map[string]any{"type": "context", "elements": []any{map[string]string{"type": "mrkdwn", "text": "HEXU scan-event notification · severity " + severity}}},
			},
		})
	}
	if mode == ModeEmail {
		subject := fmt.Sprintf("[HEXU][%s] Test notification (%s)", strings.ToUpper(severity), destinationName)
		body := fmt.Sprintf("HEXU Notification Test\n\nDestination: %s\nEvent: %s\nSeverity: %s\nOccurred: %s\n",
			destinationName, eventType, severity, occurredAt.UTC().Format(time.RFC3339))
		if scan != nil && scan.Alert != nil {
			title, detail := alertTitleDetail(eventType, severity, scan, destinationName, occurredAt)
			subject = fmt.Sprintf("[HEXU][%s] %s", strings.ToUpper(severity), title)
			body = fmt.Sprintf("HEXU Alert Notification\n\n%s\n\nEvent: %s\nSeverity: %s\nOccurred: %s\nDestination: %s\n",
				detail, eventType, severity, occurredAt.UTC().Format(time.RFC3339), destinationName)
		} else if scan != nil {
			subject = fmt.Sprintf("[HEXU][%s] %s scan %s — %s", strings.ToUpper(severity), scan.ScanType, scan.Status, scan.RepoFullName)
			body = fmt.Sprintf("HEXU Scan Notification\n\nRepository: %s\nProject: %s (%s)\nScan Type: %s\nStatus: %s\nScan Request ID: %s\nSeverity: %s\nOccurred: %s\nDestination: %s\n",
				scan.RepoFullName, scan.ProjectName, scan.ProjectID.String(), scan.ScanType, scan.Status,
				scan.ScanRequestID.String(), severity, occurredAt.UTC().Format(time.RFC3339), destinationName)
		}
		payload := map[string]any{
			"specversion":   "hexu.notification.v1",
			"channel":       "email",
			"type":          eventType,
			"severity":      severity,
			"occurred_at":   occurredAt.UTC(),
			"delivery_mode": "at-least-once",
			"destination":   map[string]string{"name": destinationName},
			"subject":       subject,
			"body":          body,
		}
		if scan != nil {
			payload["scan"] = scan
		}
		return json.Marshal(payload)
	}
	payload := map[string]any{
		"specversion":   "hexu.notification.v1",
		"type":          eventType,
		"severity":      severity,
		"occurred_at":   occurredAt.UTC(),
		"delivery_mode": "at-least-once",
		"destination":   map[string]string{"name": destinationName},
	}
	if scan != nil {
		payload["scan"] = scan
	} else {
		payload["test"] = map[string]string{"message": "HEXU notification test"}
	}
	return json.Marshal(payload)
}

// ReadBoundedResponse drains a response body only far enough to record a
// bounded diagnostic snippet.
func ReadBoundedResponse(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, MaxResponseBytes+1))
}
