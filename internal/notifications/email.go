package notifications

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	TLSModeStartTLS = "starttls"
	TLSModeSMTPS    = "smtps"
	TLSModeNone     = "none"
)

// EmailConfig defines SMTP relay parameters and recipients for email notifications.
// Serialized copies inside notification_destinations are sealed with AES-256-GCM.
type EmailConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	TLSMode  string   `json:"tls_mode"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

func validHeaderText(s string, maxLen int) bool {
	return len(s) > 0 && len(s) <= maxLen && !strings.ContainsAny(s, "\x00\r\n")
}

func validateEmailAddr(raw string) (string, error) {
	addr := strings.TrimSpace(raw)
	if !validHeaderText(addr, 254) {
		return "", &URLPolicyError{Reason: "email address must be bounded and single-line"}
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil || parsed.Address != addr || strings.ContainsAny(addr, "<> ") {
		return "", &URLPolicyError{Reason: fmt.Sprintf("invalid email address %q", raw)}
	}
	return addr, nil
}

// ValidateEmailConfig checks SMTP host SSRF rules, TLS requirements, credentials,
// and sender/recipient email addresses, returning normalized config + allowPrivate.
func ValidateEmailConfig(cfg EmailConfig) (EmailConfig, bool, error) {
	out := cfg
	out.Host = strings.TrimSuffix(strings.TrimSpace(cfg.Host), ".")
	if !validHeaderText(out.Host, 253) || strings.ContainsAny(out.Host, " \t/\\") {
		return out, false, &URLPolicyError{Reason: "smtp host is required and must be a bare hostname or IP"}
	}
	lowerHost := strings.ToLower(strings.Trim(out.Host, "[]"))
	if metadataHost(lowerHost) {
		return out, false, &URLPolicyError{Reason: "cloud metadata endpoints are blocked"}
	}
	allowPrivate := lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost")
	if addr, isIP := parseIP(lowerHost); isIP {
		if forbiddenIP(addr) {
			return out, false, &URLPolicyError{Reason: "link-local, multicast, and unspecified SMTP addresses are blocked"}
		}
		allowPrivate = allowPrivate || privateIP(addr)
		out.Host = addr.String()
	} else {
		out.Host = lowerHost
	}

	out.TLSMode = strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if out.TLSMode == "" {
		out.TLSMode = TLSModeStartTLS
	}
	switch out.TLSMode {
	case TLSModeStartTLS, TLSModeSMTPS:
	case TLSModeNone:
		if !allowPrivate {
			return out, false, &URLPolicyError{Reason: "remote SMTP destinations must use starttls or smtps"}
		}
	default:
		return out, false, &URLPolicyError{Reason: "tls_mode must be starttls, smtps, or none"}
	}

	if out.Port == 0 {
		switch out.TLSMode {
		case TLSModeSMTPS:
			out.Port = 465
		case TLSModeNone:
			out.Port = 25
		default:
			out.Port = 587
		}
	}
	if out.Port < 1 || out.Port > 65535 {
		return out, false, &URLPolicyError{Reason: "smtp port must be between 1 and 65535"}
	}

	out.Username = strings.TrimSpace(cfg.Username)
	if len(out.Username) > 256 || strings.ContainsAny(out.Username, "\x00\r\n") {
		return out, false, &URLPolicyError{Reason: "smtp username contains invalid control characters"}
	}
	if len(cfg.Password) > 256 || strings.ContainsAny(cfg.Password, "\x00\r\n") {
		return out, false, &URLPolicyError{Reason: "smtp password contains invalid control characters"}
	}
	if cfg.Password != "" && out.Username == "" {
		return out, false, &URLPolicyError{Reason: "smtp username is required when password is set"}
	}

	fromAddr, err := validateEmailAddr(cfg.From)
	if err != nil {
		return out, false, err
	}
	out.From = fromAddr

	seen := map[string]bool{}
	recipients := make([]string, 0, len(cfg.To))
	for _, rawTo := range cfg.To {
		if strings.TrimSpace(rawTo) == "" {
			continue
		}
		addr, err := validateEmailAddr(rawTo)
		if err != nil {
			return out, false, err
		}
		key := strings.ToLower(addr)
		if !seen[key] {
			seen[key] = true
			recipients = append(recipients, addr)
		}
	}
	if len(recipients) == 0 || len(recipients) > 10 {
		return out, false, &URLPolicyError{Reason: "between 1 and 10 valid recipient email addresses are required"}
	}
	out.To = recipients
	return out, allowPrivate, nil
}

// RedactedEmailDisplay formats a safe display label excluding SMTP credentials.
func RedactedEmailDisplay(cfg EmailConfig) string {
	target := ""
	if len(cfg.To) == 1 {
		target = cfg.To[0]
	} else if len(cfg.To) > 1 {
		target = fmt.Sprintf("%s (+%d)", cfg.To[0], len(cfg.To)-1)
	}
	host := cfg.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("smtp+%s://%s:%d -> %s", cfg.TLSMode, host, cfg.Port, target)
}

// RetryableSMTPCode classifies 4xx temporary SMTP failures as retryable.
func RetryableSMTPCode(code int) bool {
	return code >= 400 && code < 500
}

type smtpPlainAuth struct {
	username     string
	password     string
	host         string
	allowPrivate bool
}

func (a smtpPlainAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS && !a.allowPrivate {
		return "", nil, &URLPolicyError{Reason: "refusing unencrypted SMTP AUTH to remote server"}
	}
	if server.Name != a.host {
		return "", nil, fmt.Errorf("smtp auth hostname mismatch")
	}
	return "PLAIN", []byte("\x00" + a.username + "\x00" + a.password), nil
}

func (a smtpPlainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, fmt.Errorf("unexpected SMTP AUTH challenge")
	}
	return nil, nil
}

func sanitizeHeaderValue(value string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, strings.TrimSpace(value))
}

func smtpErrorCode(err error) int {
	var tpe *textproto.Error
	if errors.As(err, &tpe) {
		return tpe.Code
	}
	return 0
}

// SendEmail delivers one notification payload via SMTP with SSRF IP validation
// prior to dialing and strict TLS verification unless private/loopback `none`
// mode was explicitly validated.
func SendEmail(ctx context.Context, cfg EmailConfig, rawPayload []byte, eventType, severity string, deliveryID uuid.UUID) (int, error) {
	norm, allowPrivate, err := ValidateEmailConfig(cfg)
	if err != nil {
		return 0, err
	}

	var parsed struct {
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}
	if len(rawPayload) > 0 {
		_ = json.Unmarshal(rawPayload, &parsed)
	}
	subject := sanitizeHeaderValue(parsed.Subject)
	if subject == "" {
		subject = fmt.Sprintf("[HEXU][%s] %s", strings.ToUpper(severity), eventType)
	}
	body := parsed.Body
	if body == "" {
		body = string(rawPayload)
	}

	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(dialCtx, "ip", norm.Host)
	if err != nil {
		return 0, err
	}
	if len(ips) == 0 {
		return 0, fmt.Errorf("smtp host resolved no addresses")
	}
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		if err := validateResolvedIP(addr.Unmap(), allowPrivate); err != nil {
			return 0, err
		}
	}

	portStr := strconv.Itoa(norm.Port)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tlsCfg := &tls.Config{ServerName: norm.Host, MinVersion: tls.VersionTLS12}

	var conn net.Conn
	var lastErr error
	for _, ip := range ips {
		target := net.JoinHostPort(ip.String(), portStr)
		if norm.TLSMode == TLSModeSMTPS {
			c, dErr := tls.DialWithDialer(dialer, "tcp", target, tlsCfg)
			if dErr == nil {
				conn = c
				break
			}
			lastErr = dErr
			continue
		}
		c, dErr := dialer.DialContext(dialCtx, "tcp", target)
		if dErr == nil {
			conn = c
			break
		}
		lastErr = dErr
	}
	if conn == nil {
		return 0, lastErr
	}
	if dl, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	client, err := smtp.NewClient(conn, norm.Host)
	if err != nil {
		_ = conn.Close()
		return smtpErrorCode(err), err
	}
	defer func() { _ = client.Close() }()

	if err := client.Hello("hexu.local"); err != nil {
		return smtpErrorCode(err), err
	}
	if norm.TLSMode == TLSModeStartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return 0, &URLPolicyError{Reason: "smtp server does not advertise STARTTLS"}
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return smtpErrorCode(err), err
		}
	}
	if norm.Username != "" {
		auth := smtpPlainAuth{username: norm.Username, password: norm.Password, host: norm.Host, allowPrivate: allowPrivate}
		if err := client.Auth(auth); err != nil {
			return smtpErrorCode(err), err
		}
	}
	if err := client.Mail(norm.From); err != nil {
		return smtpErrorCode(err), err
	}
	for _, rcpt := range norm.To {
		if err := client.Rcpt(rcpt); err != nil {
			return smtpErrorCode(err), err
		}
	}
	w, err := client.Data()
	if err != nil {
		return smtpErrorCode(err), err
	}

	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: <%s>\r\n", norm.From)
	fmt.Fprintf(&msg, "To: %s\r\n", strings.Join(norm.To, ", "))
	fmt.Fprintf(&msg, "Subject: %s\r\n", subject)
	fmt.Fprintf(&msg, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&msg, "Message-ID: <%s@hexu.local>\r\n", deliveryID.String())
	fmt.Fprintf(&msg, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&msg, "Content-Type: text/plain; charset=utf-8\r\n")
	fmt.Fprintf(&msg, "X-Hexu-Event: %s\r\n", sanitizeHeaderValue(eventType))
	fmt.Fprintf(&msg, "X-Hexu-Severity: %s\r\n", sanitizeHeaderValue(severity))
	fmt.Fprintf(&msg, "X-Hexu-Delivery: %s\r\n\r\n", deliveryID.String())
	normalizedBody := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	msg.WriteString(normalizedBody)
	if !strings.HasSuffix(normalizedBody, "\r\n") {
		msg.WriteString("\r\n")
	}

	if _, err := w.Write(msg.Bytes()); err != nil {
		return smtpErrorCode(err), err
	}
	if err := w.Close(); err != nil {
		return smtpErrorCode(err), err
	}
	if err := client.Quit(); err != nil {
		// Some relays close immediately after 250 OK DATA; treat QUIT error after
		// DATA acceptance as delivered unless SMTP server returned an explicit error.
		if code := smtpErrorCode(err); code >= 400 {
			return code, err
		}
	}
	return 250, nil
}
