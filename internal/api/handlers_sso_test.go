package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/telemetry"
)

func TestCSPIncludesOnlySentryOrigin(t *testing.T) {
	cfg := &config.Config{Env: "development", SentryDSN: "https://publickey@ingest.example.com/42"}
	srv := New(cfg, nil, nil, zap.NewNop(), nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	srv.Engine.ServeHTTP(rec, req)
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self' https://ingest.example.com") {
		t.Fatalf("csp=%s", csp)
	}
	if strings.Contains(csp, "*") && strings.Contains(csp, "connect-src '*") {
		t.Fatalf("wildcard connect-src in %s", csp)
	}
	// Without DSN, no extra origin.
	srv2 := New(&config.Config{Env: "development"}, nil, nil, zap.NewNop(), nil)
	rec2 := httptest.NewRecorder()
	srv2.Engine.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if strings.Contains(rec2.Header().Get("Content-Security-Policy"), "ingest.example.com") {
		t.Fatalf("unexpected sentry origin without DSN")
	}
	// Explicit connect origin wins.
	srv3 := New(&config.Config{Env: "development", SentryConnectOrigin: "https://sentry.example.org"}, nil, nil, zap.NewNop(), nil)
	rec3 := httptest.NewRecorder()
	srv3.Engine.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if !strings.Contains(rec3.Header().Get("Content-Security-Policy"), "connect-src 'self' https://sentry.example.org") {
		t.Fatalf("csp3=%s", rec3.Header().Get("Content-Security-Policy"))
	}
}

func TestSentryRecoveryCapturesPanic(t *testing.T) {
	bodyCh := make(chan string, 1)
	srvMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case bodyCh <- string(b):
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srvMock.Close()
	dsn := strings.Replace(srvMock.URL, "http://", "http://publickey@", 1) + "/7"
	client, err := telemetry.NewSentryClient(dsn, "test")
	if err != nil {
		t.Fatal(err)
	}
	srv := New(&config.Config{Env: "development"}, nil, nil, zap.NewNop(), nil)
	srv.SetSentryClient(client)
	srv.Engine.GET("/panic-test", func(c *gin.Context) { panic("boom-secret-token") })
	_ = srv
	// Registering on the built engine after New is fine for gin in test mode before first request? Engine already served none.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/panic-test", nil)
	req.Header.Set("Authorization", "Bearer topsecret")
	srv.Engine.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("panic status=%d body=%s", rec.Code, rec.Body.String())
	}
	client.Flush(3 * time.Second)
	var body string
	select {
	case body = <-bodyCh:
	default:
		t.Fatal("expected captured panic envelope")
	}
	if !strings.Contains(body, "boom") {
		t.Fatalf("expected captured panic, body=%q", body)
	}
	if strings.Contains(body, "topsecret") {
		t.Fatalf("captured event leaked Authorization header: %s", body)
	}
}
