package notifications

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestValidateEmailConfig(t *testing.T) {
	validRemote := EmailConfig{
		Host:    "smtp.example.com",
		TLSMode: TLSModeStartTLS,
		From:    "hexu@example.com",
		To:      []string{"sec@example.com", "SEC@example.com", "ops@example.com"},
	}
	norm, allowPriv, err := ValidateEmailConfig(validRemote)
	if err != nil {
		t.Fatalf("valid remote config failed: %v", err)
	}
	if allowPriv || norm.Port != 587 || len(norm.To) != 2 {
		t.Fatalf("unexpected normalized config: allowPriv=%v %+v", allowPriv, norm)
	}
	if disp := RedactedEmailDisplay(norm); disp != "smtp+starttls://smtp.example.com:587 -> sec@example.com (+1)" {
		t.Fatalf("unexpected redacted display: %q", disp)
	}

	localPlain, allowPriv, err := ValidateEmailConfig(EmailConfig{
		Host: "127.0.0.1", Port: 1025, TLSMode: TLSModeNone, From: "hexu@localhost.local", To: []string{"ops@localhost.local"},
	})
	if err != nil || !allowPriv || localPlain.Port != 1025 {
		t.Fatalf("local plain config failed: allowPriv=%v err=%v", allowPriv, err)
	}

	bad := []EmailConfig{
		{Host: "169.254.169.254", From: "a@b.c", To: []string{"d@e.f"}},
		{Host: "[::ffff:169.254.169.254]", From: "a@b.c", To: []string{"d@e.f"}},
		{Host: "fd00:ec2::254", From: "a@b.c", To: []string{"d@e.f"}},
		{Host: "metadata.google.internal", From: "a@b.c", To: []string{"d@e.f"}},
		{Host: "smtp.example.com", TLSMode: TLSModeNone, From: "a@b.c", To: []string{"d@e.f"}},
		{Host: "smtp.example.com", TLSMode: "invalid", From: "a@b.c", To: []string{"d@e.f"}},
		{Host: "smtp.example.com", Port: 70000, From: "a@b.c", To: []string{"d@e.f"}},
		{Host: "smtp.example.com", From: "a@b.c\r\nBcc: evil@x.y", To: []string{"d@e.f"}},
		{Host: "smtp.example.com", From: "not-an-email", To: []string{"d@e.f"}},
		{Host: "smtp.example.com", Password: "secret-without-user", From: "a@b.c", To: []string{"d@e.f"}},
		{Host: "smtp.example.com", From: "a@b.c", To: []string{}},
	}
	for i, tc := range bad {
		_, _, err := ValidateEmailConfig(tc)
		var policy *URLPolicyError
		if !errors.As(err, &policy) {
			t.Errorf("case %d (%+v): expected URLPolicyError, got %v", i, tc, err)
		}
	}
}

type mockSMTPServer struct {
	addr     string
	closeFn  func()
	mu       sync.Mutex
	messages []string
}

func startMockSMTPServer(t *testing.T, behavior func(rcpt string) string) *mockSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mockSMTPServer{addr: ln.Addr().String(), closeFn: func() { _ = ln.Close() }}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				writeLine := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
				writeLine("220 mock-smtp ESMTP")
				var curRcpt string
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					upper := strings.ToUpper(line)
					switch {
					case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
						writeLine("250-mock-smtp")
						writeLine("250 SIZE 10485760")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						writeLine("250 2.1.0 OK")
					case strings.HasPrefix(upper, "RCPT TO:"):
						curRcpt = line
						if resp := behavior(curRcpt); resp != "" {
							writeLine(resp)
						} else {
							writeLine("250 2.1.5 OK")
						}
					case upper == "DATA":
						writeLine("354 End data with <CR><LF>.<CR><LF>")
						var body strings.Builder
						for {
							dataLine, err := r.ReadString('\n')
							if err != nil {
								return
							}
							trimmed := strings.TrimRight(dataLine, "\r\n")
							if trimmed == "." {
								break
							}
							body.WriteString(trimmed + "\n")
						}
						srv.mu.Lock()
						srv.messages = append(srv.messages, body.String())
						srv.mu.Unlock()
						writeLine("250 2.0.0 queued")
					case upper == "QUIT":
						writeLine("221 2.0.0 bye")
						return
					default:
						writeLine("250 OK")
					}
				}
			}(conn)
		}
	}()
	t.Cleanup(srv.closeFn)
	return srv
}

func TestSendEmailSuccessAndSMTPCodes(t *testing.T) {
	srv := startMockSMTPServer(t, func(rcpt string) string {
		if strings.Contains(rcpt, "tempfail@") {
			return "451 4.3.0 temporary failure"
		}
		if strings.Contains(rcpt, "permfail@") {
			return "550 5.1.1 user unknown"
		}
		return ""
	})
	host, portStr, _ := net.SplitHostPort(srv.addr)
	port, _ := strconv.Atoi(portStr)

	deliveryID := uuid.New()
	now := time.Unix(1700000000, 0)
	scan := &ScanContext{ScanRequestID: uuid.New(), ProjectID: uuid.New(), ProjectName: "app", RepoFullName: "o/app", ScanType: "dependency-vulnerabilities", Status: "failed"}
	payload, err := BuildPayload(ModeEmail, EventScanFailed, "error", scan, "sec-mail", now)
	if err != nil {
		t.Fatalf("BuildPayload email: %v", err)
	}

	code, err := SendEmail(context.Background(), EmailConfig{
		Host: host, Port: port, TLSMode: TLSModeNone, From: "hexu@localhost.local", To: []string{"ok@localhost.local"},
	}, payload, EventScanFailed, "error", deliveryID)
	if err != nil || code != 250 {
		t.Fatalf("SendEmail ok failed: code=%d err=%v", code, err)
	}
	srv.mu.Lock()
	if len(srv.messages) != 1 || !strings.Contains(srv.messages[0], "Subject: [HEXU][ERROR]") || !strings.Contains(srv.messages[0], deliveryID.String()) {
		srv.mu.Unlock()
		t.Fatalf("unexpected captured SMTP message: %v", srv.messages)
	}
	srv.mu.Unlock()

	code, err = SendEmail(context.Background(), EmailConfig{
		Host: host, Port: port, TLSMode: TLSModeNone, From: "hexu@localhost.local", To: []string{"tempfail@localhost.local"},
	}, payload, EventScanFailed, "error", deliveryID)
	if err == nil || code != 451 || !RetryableSMTPCode(code) {
		t.Fatalf("expected retryable 451, got code=%d err=%v", code, err)
	}

	code, err = SendEmail(context.Background(), EmailConfig{
		Host: host, Port: port, TLSMode: TLSModeNone, From: "hexu@localhost.local", To: []string{"permfail@localhost.local"},
	}, payload, EventScanFailed, "error", deliveryID)
	if err == nil || code != 550 || RetryableSMTPCode(code) {
		t.Fatalf("expected non-retryable 550, got code=%d err=%v", code, err)
	}
}
