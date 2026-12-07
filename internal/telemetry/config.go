// Package telemetry provides zero-bloat OpenTelemetry OTLP/HTTP trace export,
// W3C traceparent context propagation, and Prometheus operational metrics.
package telemetry

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/dvorinka/hexu/internal/buildinfo"
)

// Config governs OTLP/HTTP trace batching and export behavior.
type Config struct {
	ServiceName        string
	ServiceVersion     string
	Environment        string
	OTLPEndpoint       string
	OTLPTracesEndpoint string
	OTLPProtocol       string
	OTLPHeaders        string
	SampleRatio        float64
	FlushInterval      time.Duration
	ExportTimeout      time.Duration
	MaxBatchSize       int
	MaxQueueSize       int
}

// ParseOTLPHeaders parses comma-separated key=value OTLP header pairs with
// percent-decoding on values (such as Authorization=Bearer%20token).
func ParseOTLPHeaders(raw string) (map[string]string, error) {
	out := make(map[string]string)
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out, nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return nil, fmt.Errorf("OTEL_EXPORTER_OTLP_HEADERS contains invalid control characters")
	}
	for _, entry := range strings.Split(trimmed, ",") {
		pair := strings.TrimSpace(entry)
		if pair == "" {
			continue
		}
		eq := strings.IndexByte(pair, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("OTEL_EXPORTER_OTLP_HEADERS entry %q must use key=value syntax", pair)
		}
		key := strings.TrimSpace(pair[:eq])
		rawVal := strings.TrimSpace(pair[eq+1:])
		if key == "" || strings.ContainsAny(key, " \t\r\n\x00:") {
			return nil, fmt.Errorf("OTEL_EXPORTER_OTLP_HEADERS contains invalid header name %q", key)
		}
		val, err := url.QueryUnescape(rawVal)
		if err != nil {
			return nil, fmt.Errorf("decode OTLP header %q value: %w", key, err)
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			return nil, fmt.Errorf("OTLP header %q value contains control characters", key)
		}
		out[key] = val
	}
	return out, nil
}

// ResolveTracesURL validates and resolves the OTLP/HTTP traces URL. When both
// endpoints are empty, it returns an empty string (OTLP export disabled).
func ResolveTracesURL(baseEndpoint, tracesEndpoint string) (string, error) {
	base := strings.TrimSpace(baseEndpoint)
	traces := strings.TrimSpace(tracesEndpoint)
	if traces != "" {
		return validateHTTPURL(traces, "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
	}
	if base == "" {
		return "", nil
	}
	validated, err := validateHTTPURL(base, "OTEL_EXPORTER_OTLP_ENDPOINT")
	if err != nil {
		return "", err
	}
	u, _ := url.Parse(validated)
	cleanPath := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(cleanPath, "/v1/traces") {
		u.Path = cleanPath + "/v1/traces"
	} else {
		u.Path = cleanPath
	}
	return u.String(), nil
}

func validateHTTPURL(raw, field string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("%s contains invalid control characters", field)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid %s: %w", field, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("%s must be an http or https URL with host", field)
	}
	return u.String(), nil
}

// RedactedEndpoint strips userinfo, query parameters, and fragments from a URL
// so credentials embedded in endpoint URLs never reach API payloads or logs.
func RedactedEndpoint(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func normalizeConfig(cfg Config) (Config, string, map[string]string, error) {
	if strings.TrimSpace(cfg.ServiceName) == "" {
		cfg.ServiceName = "hexu-api"
	}
	if strings.TrimSpace(cfg.ServiceVersion) == "" {
		cfg.ServiceVersion = buildinfo.Current().Version
	}
	if strings.TrimSpace(cfg.Environment) == "" {
		cfg.Environment = "development"
	}
	proto := strings.ToLower(strings.TrimSpace(cfg.OTLPProtocol))
	if proto == "" {
		proto = "http/protobuf"
	}
	if proto != "http/protobuf" && proto != "http/json" {
		return cfg, "", nil, fmt.Errorf("OTEL_EXPORTER_OTLP_PROTOCOL %q unsupported; use http/protobuf or http/json (grpc is unsupported)", cfg.OTLPProtocol)
	}
	cfg.OTLPProtocol = proto

	if cfg.SampleRatio < 0 || cfg.SampleRatio > 1 {
		return cfg, "", nil, fmt.Errorf("OTEL sample ratio must be between 0.0 and 1.0")
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 5 * time.Second
	}
	if cfg.ExportTimeout <= 0 {
		cfg.ExportTimeout = 5 * time.Second
	}
	if cfg.MaxBatchSize <= 0 {
		cfg.MaxBatchSize = 64
	}
	if cfg.MaxQueueSize <= 0 {
		cfg.MaxQueueSize = 1024
	}

	tracesURL, err := ResolveTracesURL(cfg.OTLPEndpoint, cfg.OTLPTracesEndpoint)
	if err != nil {
		return cfg, "", nil, err
	}
	headers, err := ParseOTLPHeaders(cfg.OTLPHeaders)
	if err != nil {
		return cfg, "", nil, err
	}
	return cfg, tracesURL, headers, nil
}
