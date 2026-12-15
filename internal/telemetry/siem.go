package telemetry

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/notifications"
)

// SIEMEvent is a transport-neutral audit event for SIEM delivery.
type SIEMEvent struct {
	ID         string          `json:"id"`
	OrgID      string          `json:"org_id,omitempty"`
	UserID     *string         `json:"user_id,omitempty"`
	ActorEmail string          `json:"actor_email,omitempty"`
	ActorName  string          `json:"actor_name,omitempty"`
	Action     string          `json:"action"`
	Subject    string          `json:"subject"`
	Metadata   json.RawMessage `json:"metadata,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

// SIEMSinkConfig describes one delivery destination. Secret is plaintext in
// memory only (decrypted by caller); it is never logged.
type SIEMSinkConfig struct {
	Mode     string // webhook | syslog_tls | otlp_logs
	Endpoint string
	Secret   string
	Headers  map[string]string
	// TLSConfig optionally overrides syslog TLS verification (used in tests /
	// private CA deployments). Nil uses system roots with ServerName.
	TLSConfig *tls.Config
	Timeout   time.Duration
}

func siemHMAC(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// DeliverSIEM sends events to the configured sink. It returns an error on any
// transport/validation failure; callers must not advance their cursor then.
func DeliverSIEM(ctx context.Context, client *http.Client, cfg SIEMSinkConfig, events []SIEMEvent) error {
	if len(events) == 0 {
		return nil
	}
	switch cfg.Mode {
	case "webhook":
		return deliverWebhook(ctx, client, cfg, events)
	case "otlp_logs":
		return deliverOTLP(ctx, client, cfg, events)
	case "syslog_tls":
		return deliverSyslog(ctx, cfg, events)
	default:
		return fmt.Errorf("unsupported SIEM mode %q", cfg.Mode)
	}
}

func httpClientFor(client *http.Client, allowPrivate bool, timeout time.Duration) *http.Client {
	if client != nil {
		return client
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return notifications.HTTPClient(timeout, allowPrivate)
}

func doPost(ctx context.Context, client *http.Client, cfg SIEMSinkConfig, body []byte, contentType string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range cfg.Headers {
		// Skip hop-by-hop / framing headers supplied by users.
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "host" || lk == "transfer-encoding" {
			continue
		}
		req.Header.Set(k, v)
	}
	if cfg.Secret != "" && cfg.Mode == "webhook" {
		req.Header.Set("X-Hexu-Signature-256", siemHMAC(cfg.Secret, body))
	}
	if cfg.Secret != "" && cfg.Mode == "otlp_logs" {
		req.Header.Set("Authorization", "Bearer "+cfg.Secret)
		req.Header.Set("X-Hexu-Signature-256", siemHMAC(cfg.Secret, body))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("SIEM endpoint returned status %d", resp.StatusCode)
	}
	return nil
}

func deliverWebhook(ctx context.Context, client *http.Client, cfg SIEMSinkConfig, events []SIEMEvent) error {
	_, allowPrivate, err := notifications.ValidateWebhookURL(cfg.Endpoint)
	if err != nil {
		return fmt.Errorf("invalid SIEM webhook endpoint: %w", err)
	}
	payload := map[string]any{"source": "hexu", "count": len(events), "events": events}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return doPost(ctx, httpClientFor(client, allowPrivate, cfg.Timeout), cfg, body, "application/json")
}

func deliverOTLP(ctx context.Context, client *http.Client, cfg SIEMSinkConfig, events []SIEMEvent) error {
	_, allowPrivate, err := notifications.ValidateWebhookURL(cfg.Endpoint)
	if err != nil {
		return fmt.Errorf("invalid SIEM OTLP endpoint: %w", err)
	}
	records := make([]map[string]any, 0, len(events))
	for _, e := range events {
		attrs := []map[string]any{
			{"key": "event_id", "value": map[string]any{"stringValue": e.ID}},
			{"key": "org_id", "value": map[string]any{"stringValue": e.OrgID}},
			{"key": "action", "value": map[string]any{"stringValue": e.Action}},
			{"key": "subject", "value": map[string]any{"stringValue": e.Subject}},
			{"key": "actor_email", "value": map[string]any{"stringValue": e.ActorEmail}},
		}
		if e.UserID != nil {
			attrs = append(attrs, map[string]any{"key": "user_id", "value": map[string]any{"stringValue": *e.UserID}})
		}
		records = append(records, map[string]any{
			"timeUnixNano": strconv.FormatInt(e.CreatedAt.UnixNano(), 10),
			"severityText": "INFO",
			"body":         map[string]any{"stringValue": e.Action + " " + e.Subject},
			"attributes":   attrs,
		})
	}
	payload := map[string]any{
		"resourceLogs": []any{
			map[string]any{
				"resource": map[string]any{"attributes": []map[string]any{
					{"key": "service.name", "value": map[string]any{"stringValue": "hexu"}},
				}},
				"scopeLogs": []any{
					map[string]any{
						"scope":      map[string]any{"name": "hexu-audit", "version": "1"},
						"logRecords": records,
					},
				},
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return doPost(ctx, httpClientFor(client, allowPrivate, cfg.Timeout), cfg, body, "application/json")
}

func syslogEscapeSD(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`)
	return r.Replace(s)
}

func syslogAction(action string) string {
	if strings.TrimSpace(action) == "" {
		return "audit"
	}
	var b strings.Builder
	for _, ch := range action {
		if ch == '-' || ch == '_' || ch == '.' || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			b.WriteRune(ch)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "audit"
	}
	return b.String()
}

// FormatSyslogFrame renders one RFC 5424 frame (without trailing newline).
func FormatSyslogFrame(e SIEMEvent) string {
	ts := e.CreatedAt.UTC().Format(time.RFC3339)
	user := ""
	if e.UserID != nil {
		user = *e.UserID
	}
	return fmt.Sprintf("<14>1 %s hexu hexu-audit - %s [audit@49000 event_id=\"%s\" org_id=\"%s\" user_id=\"%s\" actor=\"%s\"] %s",
		ts, syslogAction(e.Action),
		syslogEscapeSD(e.ID), syslogEscapeSD(e.OrgID), syslogEscapeSD(user), syslogEscapeSD(e.ActorEmail),
		e.Subject)
}

func deliverSyslog(ctx context.Context, cfg SIEMSinkConfig, events []SIEMEvent) error {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	endpoint = strings.TrimPrefix(endpoint, "tls://")
	endpoint = strings.TrimPrefix(endpoint, "syslog://")
	endpoint = strings.TrimPrefix(endpoint, "tcp://")
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		// No port supplied: default syslog-over-TLS port.
		host = endpoint
		port = "6514"
	}
	if host == "" {
		return fmt.Errorf("invalid syslog endpoint: missing host")
	}
	// SSRF policy: validate as HTTPS URL (hostname / local host allowed per
	// notifications policy; metadata/link-local always blocked). For bare
	// public IP literals ValidateWebhookURL intentionally rejects, matching
	// the spec'd call-site behaviour.
	_, allowPrivate, err := notifications.ValidateWebhookURL("https://" + net.JoinHostPort(host, port))
	if err != nil {
		return fmt.Errorf("invalid syslog endpoint: %w", err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	// Resolve and re-validate (DNS-rebinding defence), mirroring
	// notifications.HTTPClient dial checks.
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("resolve syslog host: %w", err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("syslog host resolved no addresses")
	}
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
			return fmt.Errorf("syslog host resolves to a blocked address")
		}
		if (addr.IsLoopback() || addr.IsPrivate()) && !allowPrivate {
			return fmt.Errorf("syslog host resolves to a private address")
		}
	}
	tlsCfg := cfg.TLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12} //nolint:gosec // TLS 1.2 floor explicit
	}
	dialer := &net.Dialer{Timeout: timeout}
	// Dial the first validated IP with TLS ServerName pinned to host.
	target := net.JoinHostPort(ips[0].String(), port)
	conn, err := tls.DialWithDialer(dialer, "tcp", target, tlsCfg)
	if err != nil {
		return fmt.Errorf("dial syslog TLS: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var buf bytes.Buffer
	for _, e := range events {
		buf.WriteString(FormatSyslogFrame(e))
		buf.WriteByte('\n')
	}
	if _, err := conn.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write syslog: %w", err)
	}
	return nil
}
