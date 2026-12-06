package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

// SpanKind represents the OpenTelemetry span kind enum value.
type SpanKind int

const (
	SpanKindInternal SpanKind = 1
	SpanKindServer   SpanKind = 2
	SpanKindClient   SpanKind = 3
)

// StatusCode represents the OpenTelemetry span status code enum value.
type StatusCode int

const (
	StatusUnset StatusCode = 0
	StatusOK    StatusCode = 1
	StatusError StatusCode = 2
)

// AttrKind identifies the typed representation of a span attribute.
type AttrKind int

const (
	AttrString AttrKind = iota
	AttrInt
	AttrBool
)

// Attr is a bounded key-value attribute attached to spans.
type Attr struct {
	Key    string
	Kind   AttrKind
	StrVal string
	IntVal int64
	Bool   bool
}

func StringAttr(key, value string) Attr {
	return Attr{Key: key, Kind: AttrString, StrVal: value}
}

func IntAttr(key string, value int64) Attr {
	return Attr{Key: key, Kind: AttrInt, IntVal: value}
}

func BoolAttr(key string, value bool) Attr {
	return Attr{Key: key, Kind: AttrBool, Bool: value}
}

// TraceContext models a parsed W3C traceparent header.
type TraceContext struct {
	TraceID [16]byte
	SpanID  [8]byte
	Flags   byte
}

func (tc TraceContext) Sampled() bool {
	return (tc.Flags & 0x01) != 0
}

// FormatTraceparent formats tc according to W3C Trace Context version 00.
func FormatTraceparent(tc TraceContext) string {
	return fmt.Sprintf("00-%s-%s-%02x",
		hex.EncodeToString(tc.TraceID[:]),
		hex.EncodeToString(tc.SpanID[:]),
		tc.Flags,
	)
}

// ParseTraceparent parses a W3C traceparent header value, rejecting version ff
// and all-zero trace/span IDs.
func ParseTraceparent(header string) (TraceContext, bool) {
	var tc TraceContext
	parts := strings.Split(strings.TrimSpace(header), "-")
	if len(parts) != 4 {
		return tc, false
	}
	version, traceHex, spanHex, flagsHex := parts[0], parts[1], parts[2], parts[3]
	if len(version) != 2 || len(traceHex) != 32 || len(spanHex) != 16 || len(flagsHex) != 2 {
		return tc, false
	}
	vBytes, err := hex.DecodeString(version)
	if err != nil || len(vBytes) != 1 || vBytes[0] == 0xff {
		return tc, false
	}
	tBytes, err := hex.DecodeString(traceHex)
	if err != nil || len(tBytes) != 16 || isAllZero(tBytes) {
		return tc, false
	}
	sBytes, err := hex.DecodeString(spanHex)
	if err != nil || len(sBytes) != 8 || isAllZero(sBytes) {
		return tc, false
	}
	fBytes, err := hex.DecodeString(flagsHex)
	if err != nil || len(fBytes) != 1 {
		return tc, false
	}
	copy(tc.TraceID[:], tBytes)
	copy(tc.SpanID[:], sBytes)
	tc.Flags = fBytes[0]
	return tc, true
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

type spanContextKey struct{}

// Span represents an active in-flight trace span.
type Span struct {
	mu           sync.Mutex
	tracer       *Tracer
	TraceID      [16]byte
	SpanID       [8]byte
	ParentSpanID [8]byte
	HasParent    bool
	Sampled      bool
	Name         string
	Kind         SpanKind
	StartTime    time.Time
	Attrs        []Attr
	Status       StatusCode
	StatusMsg    string
	ended        bool
}

// FinishedSpan is an immutable completed span snapshot queued for OTLP export.
type FinishedSpan struct {
	TraceID      [16]byte
	SpanID       [8]byte
	ParentSpanID [8]byte
	HasParent    bool
	Name         string
	Kind         SpanKind
	StartTime    time.Time
	EndTime      time.Time
	Attrs        []Attr
	Status       StatusCode
	StatusMsg    string
}

func (s *Span) Context() TraceContext {
	if s == nil {
		return TraceContext{}
	}
	var flags byte
	if s.Sampled {
		flags = 0x01
	}
	return TraceContext{TraceID: s.TraceID, SpanID: s.SpanID, Flags: flags}
}

func (s *Span) SetName(name string) {
	if s == nil || strings.TrimSpace(name) == "" {
		return
	}
	s.mu.Lock()
	s.Name = name
	s.mu.Unlock()
}

func (s *Span) SetStatus(code StatusCode, msg string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.Status = code
	s.StatusMsg = msg
	s.mu.Unlock()
}

func (s *Span) SetAttr(attr Attr) {
	if s == nil || attr.Key == "" {
		return
	}
	s.mu.Lock()
	for i := range s.Attrs {
		if s.Attrs[i].Key == attr.Key {
			s.Attrs[i] = attr
			s.mu.Unlock()
			return
		}
	}
	s.Attrs = append(s.Attrs, attr)
	s.mu.Unlock()
}

func (s *Span) End() {
	if s == nil || s.tracer == nil {
		return
	}
	s.tracer.End(s)
}

func ContextWithSpan(ctx context.Context, span *Span) context.Context {
	if span == nil {
		return ctx
	}
	return context.WithValue(ctx, spanContextKey{}, span)
}

func SpanFromContext(ctx context.Context) *Span {
	if ctx == nil {
		return nil
	}
	span, _ := ctx.Value(spanContextKey{}).(*Span)
	return span
}

// TraceIDFromContext returns the active lowercase hex trace ID, or "" when absent.
func TraceIDFromContext(ctx context.Context) string {
	span := SpanFromContext(ctx)
	if span == nil || isAllZero(span.TraceID[:]) {
		return ""
	}
	return hex.EncodeToString(span.TraceID[:])
}

// InjectHTTPHeaders writes W3C traceparent onto outbound HTTP headers when an
// active span exists in ctx.
func InjectHTTPHeaders(ctx context.Context, h http.Header) {
	if h == nil {
		return
	}
	span := SpanFromContext(ctx)
	if span == nil || isAllZero(span.TraceID[:]) || isAllZero(span.SpanID[:]) {
		return
	}
	h.Set("traceparent", FormatTraceparent(span.Context()))
}

// TracerStats captures secret-free runtime telemetry health counters.
type TracerStats struct {
	ServiceName     string     `json:"service_name"`
	OTLPEnabled     bool       `json:"otlp_enabled"`
	OTLPProtocol    string     `json:"otlp_protocol"`
	OTLPEndpoint    string     `json:"otlp_endpoint"`
	SampleRatio     float64    `json:"sample_ratio"`
	SpansRecorded   uint64     `json:"spans_recorded"`
	SpansExported   uint64     `json:"spans_exported"`
	SpansDropped    uint64     `json:"spans_dropped"`
	ExportErrors    uint64     `json:"export_errors"`
	LastExportAt    *time.Time `json:"last_export_at"`
	LastExportError string     `json:"last_export_error"`
}

// Tracer manages span creation, W3C propagation, and async OTLP/HTTP batching.
type Tracer struct {
	cfg        Config
	tracesURL  string
	headers    map[string]string
	secrets    []string
	log        *zap.Logger
	httpClient *http.Client

	queue        chan FinishedSpan
	stopCh       chan struct{}
	doneCh       chan struct{}
	shutdownOnce sync.Once

	recorded atomic.Uint64
	exported atomic.Uint64
	dropped  atomic.Uint64
	errCount atomic.Uint64

	exportMu      sync.RWMutex
	lastExportAt  *time.Time
	lastExportErr string
}

// NewDisabled returns an inactive in-memory tracer that still generates W3C
// trace/span IDs for request correlation without opening outbound connections.
func NewDisabled(serviceName, version, env string) *Tracer {
	cfg, _, _, _ := normalizeConfig(Config{
		ServiceName:    serviceName,
		ServiceVersion: version,
		Environment:    env,
		SampleRatio:    1.0,
	})
	return &Tracer{cfg: cfg, log: zap.NewNop()}
}

// New validates cfg and starts the async OTLP/HTTP trace exporter when an
// OTLP endpoint is configured.
func New(cfg Config, log *zap.Logger) (*Tracer, error) {
	if log == nil {
		log = zap.NewNop()
	}
	norm, tracesURL, headers, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	secrets := make([]string, 0, len(headers))
	for _, v := range headers {
		if len(v) >= 6 {
			secrets = append(secrets, v)
		}
	}
	t := &Tracer{
		cfg:       norm,
		tracesURL: tracesURL,
		headers:   headers,
		secrets:   secrets,
		log:       log,
	}
	if tracesURL != "" {
		t.httpClient = &http.Client{Timeout: norm.ExportTimeout}
		t.queue = make(chan FinishedSpan, norm.MaxQueueSize)
		t.stopCh = make(chan struct{})
		t.doneCh = make(chan struct{})
		go t.flushLoop()
	}
	return t, nil
}

func (t *Tracer) Start(ctx context.Context, name string, kind SpanKind, attrs ...Attr) (context.Context, *Span) {
	if t == nil {
		return ctx, nil
	}
	var traceID [16]byte
	var parentID [8]byte
	var hasParent bool
	var sampled bool
	if parent := SpanFromContext(ctx); parent != nil && !isAllZero(parent.TraceID[:]) {
		traceID = parent.TraceID
		parentID = parent.SpanID
		hasParent = true
		sampled = parent.Sampled
	} else {
		traceID = newRandomTraceID()
		sampled = t.shouldSample(traceID)
	}
	span := &Span{
		tracer:       t,
		TraceID:      traceID,
		SpanID:       newRandomSpanID(),
		ParentSpanID: parentID,
		HasParent:    hasParent,
		Sampled:      sampled,
		Name:         name,
		Kind:         kind,
		StartTime:    time.Now().UTC(),
		Attrs:        append([]Attr(nil), attrs...),
	}
	return ContextWithSpan(ctx, span), span
}

func (t *Tracer) StartFromHTTP(ctx context.Context, r *http.Request, name string, attrs ...Attr) (context.Context, *Span) {
	if t == nil {
		return ctx, nil
	}
	var traceID [16]byte
	var parentID [8]byte
	var hasParent bool
	var sampled bool
	if r != nil {
		if tc, ok := ParseTraceparent(r.Header.Get("traceparent")); ok {
			traceID = tc.TraceID
			parentID = tc.SpanID
			hasParent = true
			sampled = tc.Sampled() && t.cfg.SampleRatio > 0
		}
	}
	if !hasParent {
		if parent := SpanFromContext(ctx); parent != nil && !isAllZero(parent.TraceID[:]) {
			traceID = parent.TraceID
			parentID = parent.SpanID
			hasParent = true
			sampled = parent.Sampled
		} else {
			traceID = newRandomTraceID()
			sampled = t.shouldSample(traceID)
		}
	}
	span := &Span{
		tracer:       t,
		TraceID:      traceID,
		SpanID:       newRandomSpanID(),
		ParentSpanID: parentID,
		HasParent:    hasParent,
		Sampled:      sampled,
		Name:         name,
		Kind:         SpanKindServer,
		StartTime:    time.Now().UTC(),
		Attrs:        append([]Attr(nil), attrs...),
	}
	return ContextWithSpan(ctx, span), span
}

func (t *Tracer) End(span *Span) {
	if t == nil || span == nil {
		return
	}
	span.mu.Lock()
	if span.ended {
		span.mu.Unlock()
		return
	}
	span.ended = true
	fin := FinishedSpan{
		TraceID:      span.TraceID,
		SpanID:       span.SpanID,
		ParentSpanID: span.ParentSpanID,
		HasParent:    span.HasParent,
		Name:         span.Name,
		Kind:         span.Kind,
		StartTime:    span.StartTime,
		EndTime:      time.Now().UTC(),
		Attrs:        append([]Attr(nil), span.Attrs...),
		Status:       span.Status,
		StatusMsg:    span.StatusMsg,
	}
	sampled := span.Sampled
	span.mu.Unlock()

	t.recorded.Add(1)
	if t.queue == nil || !sampled {
		return
	}
	select {
	case t.queue <- fin:
	default:
		t.dropped.Add(1)
	}
}

// Shutdown drains queued spans and flushes the final OTLP batch before ctx expires.
func (t *Tracer) Shutdown(ctx context.Context) error {
	if t == nil || t.stopCh == nil {
		return nil
	}
	t.shutdownOnce.Do(func() {
		close(t.stopCh)
	})
	select {
	case <-t.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Snapshot returns a secret-free summary of tracer configuration and counters.
func (t *Tracer) Snapshot() TracerStats {
	if t == nil {
		return TracerStats{}
	}
	t.exportMu.RLock()
	lastErr := t.lastExportErr
	var lastAt *time.Time
	if t.lastExportAt != nil {
		copied := *t.lastExportAt
		lastAt = &copied
	}
	t.exportMu.RUnlock()

	return TracerStats{
		ServiceName:     t.cfg.ServiceName,
		OTLPEnabled:     t.tracesURL != "",
		OTLPProtocol:    t.cfg.OTLPProtocol,
		OTLPEndpoint:    RedactedEndpoint(t.tracesURL),
		SampleRatio:     t.cfg.SampleRatio,
		SpansRecorded:   t.recorded.Load(),
		SpansExported:   t.exported.Load(),
		SpansDropped:    t.dropped.Load(),
		ExportErrors:    t.errCount.Load(),
		LastExportAt:    lastAt,
		LastExportError: lastErr,
	}
}

func (t *Tracer) shouldSample(traceID [16]byte) bool {
	if t.cfg.SampleRatio <= 0 {
		return false
	}
	if t.cfg.SampleRatio >= 1 {
		return true
	}
	threshold := uint64(t.cfg.SampleRatio * float64(math.MaxUint64))
	val := binary.BigEndian.Uint64(traceID[8:16])
	return val <= threshold
}

func (t *Tracer) flushLoop() {
	defer close(t.doneCh)
	ticker := time.NewTicker(t.cfg.FlushInterval)
	defer ticker.Stop()

	batch := make([]FinishedSpan, 0, t.cfg.MaxBatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		t.exportBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case span := <-t.queue:
			batch = append(batch, span)
			if len(batch) >= t.cfg.MaxBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-t.stopCh:
			for {
				select {
				case span := <-t.queue:
					batch = append(batch, span)
					if len(batch) >= t.cfg.MaxBatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (t *Tracer) exportBatch(spans []FinishedSpan) {
	var (
		payload     []byte
		contentType string
		err         error
	)
	if t.cfg.OTLPProtocol == "http/json" {
		payload, err = MarshalOTLPJSON(t.cfg.ServiceName, t.cfg.ServiceVersion, t.cfg.Environment, spans)
		contentType = "application/json"
	} else {
		payload = MarshalOTLPProtobuf(t.cfg.ServiceName, t.cfg.ServiceVersion, t.cfg.Environment, spans)
		contentType = "application/x-protobuf"
	}
	if err != nil {
		t.recordExportError(err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), t.cfg.ExportTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.tracesURL, bytes.NewReader(payload))
	if err != nil {
		t.recordExportError(err.Error())
		return
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range t.headers {
		req.Header.Set(k, v)
	}
	resp, err := t.httpClient.Do(req)
	if err != nil {
		t.recordExportError(err.Error())
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		t.recordExportError(fmt.Sprintf("otlp status %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
		return
	}

	t.exported.Add(uint64(len(spans)))
	now := time.Now().UTC()
	t.exportMu.Lock()
	t.lastExportAt = &now
	t.lastExportErr = ""
	t.exportMu.Unlock()
}

func (t *Tracer) recordExportError(msg string) {
	clean := msg
	for _, secret := range t.secrets {
		clean = strings.ReplaceAll(clean, secret, "[redacted]")
	}
	if len(clean) > 300 {
		clean = clean[:300]
	}
	t.errCount.Add(1)
	t.exportMu.Lock()
	t.lastExportErr = clean
	t.exportMu.Unlock()
	t.log.Warn("otlp trace export failed", zap.String("endpoint", RedactedEndpoint(t.tracesURL)), zap.String("error", clean))
}

func newRandomTraceID() [16]byte {
	var id [16]byte
	for {
		_, _ = rand.Read(id[:])
		if !isAllZero(id[:]) {
			return id
		}
	}
}

func newRandomSpanID() [8]byte {
	var id [8]byte
	for {
		_, _ = rand.Read(id[:])
		if !isAllZero(id[:]) {
			return id
		}
	}
}
