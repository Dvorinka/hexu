//go:build dbtest

package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/telemetry"
)

func TestObservabilityMetricsAuthAndOTLPTraceDB(t *testing.T) {
	st, ctx := openAPIDBTestStore(t)
	password := "hexu-dbtest-pass-1234"
	owner := seedAuthOrgUser(t, st, ctx, password)
	member, memberEmail := seedMemberUserInOrg(t, st, ctx, owner.OrgID, password)
	_ = member

	// 1. Development open /metrics scrape returns Prometheus text format with live DB gauges.
	devSrv := New(&config.Config{Env: "development", SessionTTL: time.Hour, OTELServiceName: "hexu-api"}, st, nil, zap.NewNop(), nil)
	if rec := doJSONRequest(devSrv, http.MethodGet, "/metrics", nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "hexu_metrics_db_scrape_ok 1") {
		t.Fatalf("dev GET /metrics = %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Metrics token enforcement rejects missing/wrong tokens (401) and accepts exact bearer (200).
	tokSrv := New(&config.Config{Env: "production", MetricsToken: "scrape-secret-123", SessionTTL: time.Hour, OTELServiceName: "hexu-api"}, st, nil, zap.NewNop(), nil)
	if rec := doJSONRequest(tokSrv, http.MethodGet, "/metrics", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token metrics unauth = %d, want 401", rec.Code)
	}
	if rec := doJSONRequest(tokSrv, http.MethodGet, "/metrics", nil, map[string]string{"Authorization": "Bearer wrong"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("token metrics wrong = %d, want 401", rec.Code)
	}
	if rec := doJSONRequest(tokSrv, http.MethodGet, "/metrics", nil, map[string]string{"Authorization": "Bearer scrape-secret-123"}); rec.Code != http.StatusOK {
		t.Fatalf("token metrics exact = %d, want 200", rec.Code)
	}

	// 3. Production without MetricsToken fails closed for unauth (401) and members (403), allows admin session (200).
	prodSrv := New(&config.Config{Env: "production", SessionTTL: time.Hour, OTELServiceName: "hexu-api"}, st, nil, zap.NewNop(), nil)
	ownerCookie := sessionCookieFromLogin(t, devSrv, owner.Email, password)
	memberCookie := sessionCookieFromLogin(t, devSrv, memberEmail, password)
	if rec := doJSONRequest(prodSrv, http.MethodGet, "/metrics", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("prod unauth /metrics = %d, want 401", rec.Code)
	}
	if rec := doJSONRequest(prodSrv, http.MethodGet, "/metrics", nil, nil, memberCookie); rec.Code != http.StatusForbidden {
		t.Fatalf("prod member /metrics = %d, want 403", rec.Code)
	}
	if rec := doJSONRequest(prodSrv, http.MethodGet, "/metrics", nil, nil, ownerCookie); rec.Code != http.StatusOK {
		t.Fatalf("prod owner /metrics = %d, want 200", rec.Code)
	}

	// 4. OTLP http/protobuf trace export, W3C traceparent preservation, and secret-free status API.
	var (
		mu       sync.Mutex
		gotAuth  string
		gotCT    string
		gotBytes []byte
	)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		gotBytes = append([]byte(nil), raw...)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	}))
	defer collector.Close()

	tracer, err := telemetry.New(telemetry.Config{
		ServiceName:    "hexu-api",
		ServiceVersion: "0.1.0",
		Environment:    "test",
		OTLPEndpoint:   collector.URL,
		OTLPProtocol:   "http/protobuf",
		OTLPHeaders:    "Authorization=Bearer%20maple-dbtest-secret",
		SampleRatio:    1.0,
		FlushInterval:  10 * time.Second,
	}, zap.NewNop())
	if err != nil {
		t.Fatalf("telemetry.New: %v", err)
	}
	devSrv.SetTracer(tracer)

	incomingTraceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	rec := doJSONRequest(devSrv, http.MethodGet, "/api/v1/observability/status", nil, map[string]string{
		"traceparent": "00-" + incomingTraceID + "-00f067aa0ba902b7-01",
	}, ownerCookie)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /observability/status = %d: %s", rec.Code, rec.Body.String())
	}
	echoed := rec.Header().Get("traceparent")
	if !strings.Contains(echoed, incomingTraceID) {
		t.Fatalf("response traceparent %q did not preserve incoming trace ID %s", echoed, incomingTraceID)
	}
	if strings.Contains(rec.Body.String(), "maple-dbtest-secret") {
		t.Fatal("observability status leaked OTLP secret")
	}

	var statusPayload struct {
		Observability struct {
			OTLPEnabled   bool   `json:"otlp_enabled"`
			OTLPProtocol  string `json:"otlp_protocol"`
			SpansRecorded uint64 `json:"spans_recorded"`
		} `json:"observability"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusPayload); err != nil {
		t.Fatalf("decode observability status: %v", err)
	}
	if !statusPayload.Observability.OTLPEnabled || statusPayload.Observability.OTLPProtocol != "http/protobuf" {
		t.Fatalf("unexpected observability payload: %+v", statusPayload.Observability)
	}

	if err := tracer.Shutdown(context.Background()); err != nil {
		t.Fatalf("tracer.Shutdown: %v", err)
	}
	mu.Lock()
	auth, ct, body := gotAuth, gotCT, gotBytes
	mu.Unlock()
	if auth != "Bearer maple-dbtest-secret" || ct != "application/x-protobuf" || len(body) == 0 {
		t.Fatalf("OTLP collector missing expected protobuf batch: auth=%q ct=%q len=%d", auth, ct, len(body))
	}
}
