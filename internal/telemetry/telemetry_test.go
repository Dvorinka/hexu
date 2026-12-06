package telemetry

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestTraceparentRoundTripAndRejection(t *testing.T) {
	valid := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	tc, ok := ParseTraceparent(valid)
	if !ok || !tc.Sampled() {
		t.Fatalf("ParseTraceparent failed: ok=%v sampled=%v", ok, tc.Sampled())
	}
	if got := FormatTraceparent(tc); got != valid {
		t.Fatalf("FormatTraceparent = %q, want %q", got, valid)
	}

	for _, bad := range []string{
		"",
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-short-00f067aa0ba902b7-01",
	} {
		if _, ok := ParseTraceparent(bad); ok {
			t.Fatalf("ParseTraceparent accepted invalid header %q", bad)
		}
	}

	tr := NewDisabled("hexu-test", "0.1.0", "test")
	ctx, span := tr.Start(context.Background(), "parent", SpanKindInternal)
	h := make(http.Header)
	InjectHTTPHeaders(ctx, h)
	span.End()
	parsed, ok := ParseTraceparent(h.Get("traceparent"))
	if !ok || parsed.TraceID != span.TraceID || parsed.SpanID != span.SpanID {
		t.Fatalf("InjectHTTPHeaders mismatch: header=%q ok=%v", h.Get("traceparent"), ok)
	}
}

func TestConfigHeadersURLResolutionAndRedaction(t *testing.T) {
	headers, err := ParseOTLPHeaders("Authorization=Bearer%20maple-secret-123,X-Team=appsec")
	if err != nil {
		t.Fatalf("ParseOTLPHeaders: %v", err)
	}
	if headers["Authorization"] != "Bearer maple-secret-123" || headers["X-Team"] != "appsec" {
		t.Fatalf("unexpected decoded headers: %+v", headers)
	}
	if _, err := ParseOTLPHeaders("Authorization=bad\nvalue"); err == nil {
		t.Fatal("expected CRLF rejection")
	}

	resolved, err := ResolveTracesURL("https://maple.example.com/otel/", "")
	if err != nil || resolved != "https://maple.example.com/otel/v1/traces" {
		t.Fatalf("ResolveTracesURL = (%q, %v)", resolved, err)
	}
	if got := RedactedEndpoint("https://user:pass@maple.example.com/v1/traces?token=abc#frag"); got != "https://maple.example.com/v1/traces" {
		t.Fatalf("RedactedEndpoint = %q", got)
	}

	if _, err := New(Config{
		OTLPEndpoint: "https://maple.example.com",
		OTLPProtocol: "grpc",
		SampleRatio:  1.0,
	}, zap.NewNop()); err == nil {
		t.Fatal("expected grpc protocol rejection")
	}
}

func TestOTLPProtobufAndJSONExportWithShutdownDrain(t *testing.T) {
	var (
		mu          sync.Mutex
		contentType string
		authHeader  string
		bodyBytes   []byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		contentType = r.Header.Get("Content-Type")
		authHeader = r.Header.Get("Authorization")
		bodyBytes = append([]byte(nil), raw...)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()

	tr, err := New(Config{
		ServiceName:    "hexu-api",
		ServiceVersion: "0.1.0",
		Environment:    "test",
		OTLPEndpoint:   srv.URL,
		OTLPProtocol:   "http/protobuf",
		OTLPHeaders:    "Authorization=Bearer%20maple-ingest-xyz",
		SampleRatio:    1.0,
		FlushInterval:  10 * time.Second,
	}, zap.NewNop())
	if err != nil {
		t.Fatalf("New tracer: %v", err)
	}

	ctx, parent := tr.Start(context.Background(), "GET /api/v1/projects", SpanKindServer, StringAttr("http.method", "GET"), IntAttr("http.status_code", 200), BoolAttr("ok", true))
	_, child := tr.Start(ctx, "job.github.sync", SpanKindInternal)
	child.SetStatus(StatusOK, "")
	child.End()
	parent.End()

	if err := tr.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	mu.Lock()
	ct, auth, pb := contentType, authHeader, bodyBytes
	mu.Unlock()
	if ct != "application/x-protobuf" || auth != "Bearer maple-ingest-xyz" || len(pb) == 0 {
		t.Fatalf("unexpected OTLP protobuf delivery: ct=%q auth=%q len=%d", ct, auth, len(pb))
	}

	// Verify wire-level protobuf structure has field 1 (resource_spans) and trace IDs.
	num, typ, n := protowire.ConsumeTag(pb)
	if n <= 0 || num != 1 || typ != protowire.BytesType {
		t.Fatalf("unexpected root protobuf tag: num=%d typ=%d n=%d", num, typ, n)
	}
	if !bytes.Contains(pb, parent.TraceID[:]) {
		t.Fatal("OTLP protobuf payload missing parent trace_id bytes")
	}

	stats := tr.Snapshot()
	if !stats.OTLPEnabled || stats.SpansRecorded != 2 || stats.SpansExported != 2 || stats.ExportErrors != 0 {
		t.Fatalf("unexpected tracer stats: %+v", stats)
	}
	if strings.Contains(stats.OTLPEndpoint, "maple-ingest-xyz") {
		t.Fatal("secret leaked in OTLPEndpoint")
	}

	// Verify OTLP/HTTP JSON serializer preserves hex trace/span IDs.
	jsonBytes, err := MarshalOTLPJSON("hexu-api", "0.1.0", "test", []FinishedSpan{{
		TraceID:   parent.TraceID,
		SpanID:    child.SpanID,
		Name:      "json-span",
		Kind:      SpanKindInternal,
		StartTime: time.Now().UTC(),
		EndTime:   time.Now().UTC(),
		Attrs:     []Attr{StringAttr("k", "v")},
		Status:    StatusError,
		StatusMsg: "boom",
	}})
	if err != nil {
		t.Fatalf("MarshalOTLPJSON: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("invalid OTLP JSON: %v", err)
	}
	if !strings.Contains(string(jsonBytes), hex.EncodeToString(parent.TraceID[:])) {
		t.Fatal("OTLP JSON missing hex traceId")
	}
}

func TestExportErrorSecretRedaction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid Bearer super-secret-token-value"))
	}))
	defer srv.Close()

	tr, err := New(Config{
		OTLPEndpoint:  srv.URL,
		OTLPProtocol:  "http/json",
		OTLPHeaders:   "Authorization=Bearer%20super-secret-token-value",
		SampleRatio:   1.0,
		FlushInterval: 50 * time.Millisecond,
	}, zap.NewNop())
	if err != nil {
		t.Fatalf("New tracer: %v", err)
	}
	_, sp := tr.Start(context.Background(), "failing-span", SpanKindInternal)
	sp.End()
	_ = tr.Shutdown(context.Background())

	stats := tr.Snapshot()
	if stats.ExportErrors == 0 || strings.Contains(stats.LastExportError, "super-secret-token-value") {
		t.Fatalf("unexpected error tracking/redaction: %+v", stats)
	}
}

func TestPrometheusExposition(t *testing.T) {
	m := NewMetrics()
	m.SetArtifactStorageInfo("object-store", true, true)
	m.RecordHTTP("GET", "/api/v1/projects", 200, 15*time.Millisecond)
	m.RecordHTTP("POST", "", 404, 150*time.Millisecond)
	m.RecordJob("github.sync", "succeeded", 250*time.Millisecond)

	var buf bytes.Buffer
	m.WritePrometheus(&buf, time.Now().Add(-5*time.Second), TracerStats{
		SpansRecorded: 4,
		SpansExported: 3,
	}, &OperationalMetricsSnapshot{
		Jobs:                   map[string]int{"queued": 2, "running": 1},
		ScanRequests:           map[string]int{"succeeded": 5},
		ScanWorkers:            map[string]int{"online": 1},
		UpdateRequests:         map[string]int{"proposed": 1},
		UpdateWorkers:          map[string]int{"online": 1},
		AgentTasks:             map[string]int{"proposed": 2},
		AgentWorkers:           map[string]int{"online": 1},
		RemediationPlans:       map[string]int{"verified": 2},
		RiskAcceptances:        map[string]int{"approved": 1},
		IntelligenceSources:    map[string]int{"succeeded": 9},
		ScanArtifacts:          map[string]int{"object-store": 3, "control-plane": 2},
		ActiveCredentialGrants: 1,
	}, true)

	out := buf.String()
	for _, want := range []string{
		`hexu_http_requests_total{method="GET",route="/api/v1/projects",status_class="2xx"} 1`,
		`hexu_http_requests_total{method="POST",route="unmatched",status_class="4xx"} 1`,
		`hexu_http_request_duration_seconds_bucket{method="GET",route="/api/v1/projects",status_class="2xx",le="+Inf"} 1`,
		`hexu_jobs_executed_total{type="github.sync",outcome="succeeded"} 1`,
		`hexu_telemetry_spans_recorded_total 4`,
		`hexu_jobs_by_status{status="queued"} 2`,
		`hexu_agent_tasks_by_status{status="proposed"} 2`,
		`hexu_agent_workers_by_status{status="online"} 1`,
		`hexu_artifact_storage_info{backend="object-store",control_plane_enabled="true",object_store_enabled="true"} 1`,
		`hexu_scan_artifacts_by_storage{storage="object-store"} 3`,
		`hexu_active_credential_grants 1`,
		`hexu_metrics_db_scrape_ok 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("Prometheus output missing %q:\n%s", want, out)
		}
	}
}
