package telemetry

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSentryNoOpWhenUnset(t *testing.T) {
	c, err := NewSentryClient("", "production")
	if err != nil {
		t.Fatal(err)
	}
	if c.Enabled() {
		t.Fatal("must be disabled")
	}
	// Must not panic/block.
	c.Capture(Event{Message: "boom Authorization: Bearer secret123"})
	c.Flush(time.Second)
}

func TestSentryScrubAndFlush(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/api/123/envelope/") {
			t.Logf("unexpected path %s", r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	dsn := strings.Replace(srv.URL, "http://", "http://publickey@", 1) + "/123"
	c, err := NewSentryClient(dsn, "production")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Enabled() {
		t.Fatal("must be enabled")
	}
	c.Capture(Event{
		Message: "failed Authorization: Bearer supersecretvalue token=abc123",
		TraceID: "trace-1",
		URLPath: "/api/v1/things",
		Query:   "token=supersecret&x=1",
		Headers: map[string]string{"Authorization": "Bearer supersecretvalue", "Cookie": "hexu_session=supersecret", "X-Custom": "ok"},
	})
	c.Flush(3 * time.Second)
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) == 0 {
		t.Fatal("expected envelope posted")
	}
	body := bodies[0]
	for _, secret := range []string{"supersecretvalue", "supersecret", "abc123"} {
		if strings.Contains(body, secret) {
			t.Fatalf("body leaked secret %q: %s", secret, body)
		}
	}
	if !strings.Contains(body, "[redacted]") {
		t.Fatalf("expected redaction markers: %s", body)
	}
	if !strings.Contains(body, "trace-1") {
		t.Fatalf("expected trace_id tag: %s", body)
	}
}

func TestParseSentryDSN(t *testing.T) {
	d, err := ParseSentryDSN("https://publickey@o0.ingest.example.com/42")
	if err != nil {
		t.Fatal(err)
	}
	if d.projectID != "42" || !strings.HasSuffix(d.envelope, "/api/42/envelope/") {
		t.Fatalf("%+v", d)
	}
	if _, err := ParseSentryDSN("not-a-url"); err == nil {
		t.Fatal("expected error")
	}
	if origin := SentryOrigin("https://key@ingest.example.com/42"); origin != "https://ingest.example.com" {
		t.Fatalf("origin=%s", origin)
	}
}
