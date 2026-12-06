package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
)

func TestRateLimiterBoundedEvictionAndCleanup(t *testing.T) {
	lim := newBoundedLimiter(2, 50*time.Millisecond, 3)

	for i := 0; i < 2; i++ {
		if !lim.checkAndRecord("k1") {
			t.Fatalf("expected checkAndRecord call %d to succeed", i+1)
		}
	}
	if lim.checkAndRecord("k1") {
		t.Fatal("expected third checkAndRecord call within window to fail")
	}

	// Wait past window and confirm allow() deletes stale map entry.
	time.Sleep(70 * time.Millisecond)
	if !lim.allow("k1") {
		t.Fatal("expected k1 to be allowed after window expiry")
	}
	lim.mu.Lock()
	if _, exists := lim.attempts["k1"]; exists {
		lim.mu.Unlock()
		t.Fatal("expected expired key k1 to be deleted from attempts map")
	}
	lim.mu.Unlock()

	// Insert more than maxKeys keys and ensure map length never exceeds maxKeys.
	lim = newBoundedLimiter(5, time.Minute, 3)
	for i := 0; i < 6; i++ {
		lim.record("ip-" + string(rune('a'+i)))
	}
	lim.mu.Lock()
	count := len(lim.attempts)
	lim.mu.Unlock()
	if count > 3 {
		t.Fatalf("limiter map grew to %d, want <= 3", count)
	}
}

func TestDeviceAuthRateLimitEnforced(t *testing.T) {
	srv := New(&config.Config{Env: "development"}, nil, nil, zap.NewNop(), nil)
	srv.deviceLimiter = newBoundedLimiter(2, time.Minute, 16)

	// Consume the 2 permitted device requests for this client IP key.
	for i := 0; i < 2; i++ {
		if !srv.deviceLimiter.checkAndRecord("192.0.2.10|cli-device") {
			t.Fatalf("expected initial deviceLimiter quota call %d to succeed", i+1)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/device", bytes.NewReader([]byte(`{}`)))
	req.RemoteAddr = "192.0.2.10:54321"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("POST /api/v1/auth/device status = %d, want 429; body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload.Error.Code != "rate_limited" {
		t.Fatalf("unexpected rate limit payload: %s", rec.Body.String())
	}
}

func TestSecurityHeadersAndHSTS(t *testing.T) {
	devSrv := New(&config.Config{Env: "development", PublicBaseURL: "http://localhost:18080"}, nil, nil, zap.NewNop(), nil)
	devReq := httptest.NewRequest(http.MethodGet, "/api/v1/meta", nil)
	devRec := httptest.NewRecorder()
	devSrv.Engine.ServeHTTP(devRec, devReq)

	if devRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/meta status = %d, want 200", devRec.Code)
	}
	if got := devRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if got := devRec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q", got)
	}
	if got := devRec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q", got)
	}
	if got := devRec.Header().Get("Content-Security-Policy"); !strings.Contains(got, "object-src 'none'") {
		t.Fatalf("CSP missing object-src 'none': %q", got)
	}
	if got := devRec.Header().Get("Permissions-Policy"); !strings.Contains(got, "camera=()") {
		t.Fatalf("Permissions-Policy = %q", got)
	}
	if got := devRec.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Fatalf("Cross-Origin-Opener-Policy = %q", got)
	}
	if got := devRec.Header().Get("X-Permitted-Cross-Domain-Policies"); got != "none" {
		t.Fatalf("X-Permitted-Cross-Domain-Policies = %q", got)
	}
	if got := devRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := devRec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("development mode unexpectedly set Strict-Transport-Security: %q", got)
	}

	prodSrv := New(&config.Config{Env: "production", PublicBaseURL: "https://hexu.example"}, nil, nil, zap.NewNop(), nil)
	prodReq := httptest.NewRequest(http.MethodGet, "/api/v1/meta", nil)
	prodRec := httptest.NewRecorder()
	prodSrv.Engine.ServeHTTP(prodRec, prodReq)

	if got := prodRec.Header().Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=31536000") {
		t.Fatalf("production HTTPS mode missing Strict-Transport-Security: %q", got)
	}
}

func TestWebhookEarlySignatureRejectionAndSizeCap(t *testing.T) {
	// Store intentionally nil: both signature-prefix rejection and body-size cap
	// must fail before querying PostgreSQL webhook secrets.
	srv := New(&config.Config{Env: "development"}, nil, nil, zap.NewNop(), nil)

	missingSigReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", bytes.NewReader([]byte(`{"zen":"hi"}`)))
	missingSigRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(missingSigRec, missingSigReq)
	if missingSigRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing signature status = %d, want 401; body=%s", missingSigRec.Code, missingSigRec.Body.String())
	}

	oversized := bytes.Repeat([]byte("a"), (2<<20)+64)
	largeReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/github", bytes.NewReader(oversized))
	largeReq.Header.Set("X-Hub-Signature-256", "sha256=deadbeef")
	largeRec := httptest.NewRecorder()
	srv.Engine.ServeHTTP(largeRec, largeReq)
	if largeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized webhook status = %d, want 413; body=%s", largeRec.Code, largeRec.Body.String())
	}
}
