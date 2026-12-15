// Package config loads HEXU runtime configuration from the environment.
package config

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/osvmirror"
)

const (
	devDefaultSecretKey         = "01234567890123456789012345678901"
	devDefaultBootstrapPassword = "hexu-admin-password"
)

var (
	s3RegionPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	s3BucketPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	instanceIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,95}$`)
)

// Config is the control-plane configuration.
type Config struct {
	Env                         string
	HTTPAddr                    string
	DatabaseURL                 string
	DBMaxConns                  int
	SecretKey                   []byte
	BootstrapEmail              string
	BootstrapPass               string
	BootstrapOrg                string
	PublicBaseURL               string
	AllowedOrigins              []string
	GitHubAPIURL                string
	GitLabBaseURL               string
	GitLabClientID              string
	GitLabClientSecret          string
	GiteaBaseURL                string
	GiteaClientID               string
	GiteaClientSecret           string
	ForgejoBaseURL              string
	ForgejoClientID             string
	ForgejoClientSecret         string
	SessionTTL                  time.Duration
	JobPollInterval             time.Duration
	SIEMFlushInterval           time.Duration
	WebDir                      string
	ManifestMaxBytes            int64
	ArtifactStorage             string
	ArtifactDir                 string
	ArtifactS3Endpoint          string
	ArtifactS3Bucket            string
	ArtifactS3Region            string
	ArtifactS3AccessKeyID       string
	ArtifactS3SecretAccessKey   string
	ArtifactS3SessionToken      string
	ArtifactS3KeyPrefix         string
	ArtifactS3PathStyle         bool
	ArtifactS3AllowInsecureHTTP bool
	ArtifactS3Timeout           time.Duration
	IntelKEVURL                 string
	IntelEPSSURL                string
	IntelOSVURL                 string
	IntelGHSAURL                string
	IntelGHSAToken              string
	IntelNVDURL                 string
	IntelNVDAPIKey              string
	IntelRustSecURL             string
	IntelGoVulnDBURL            string
	IntelOpenSSFMaliciousURL    string
	IntelPyPAURL                string
	IntelResearchURL            string
	IntelResearchToken          string
	OSVBaseURL                  string
	OSVMirrorURL                string
	OSVMirrorEcosystems         []string
	OSVMirrorInterval           time.Duration
	OSVMirrorFullRefresh        time.Duration
	AutoSyncIntelligence        bool
	MetricsToken                string
	InstanceID                  string
	Region                      string
	JobConcurrency              int
	JobLeaseTTL                 time.Duration
	SchedulerLeaseTTL           time.Duration
	WorkerStaleAfter            time.Duration
	OTELServiceName             string
	OTELEndpoint                string
	OTELTracesEndpoint          string
	OTELProtocol                string
	OTELHeaders                 string
	OTELSampleRatio             float64
	OTELFlushInterval           time.Duration
	SentryDSN                   string
	SentryConnectOrigin         string
}

// Load reads and validates configuration. Development receives explicit
// non-production defaults; production must supply real secrets.
func Load() (*Config, error) {
	cfg := &Config{
		Env:                       env("HEXU_ENV", "development"),
		HTTPAddr:                  env("HEXU_HTTP_ADDR", ":18080"),
		DatabaseURL:               env("HEXU_DATABASE_URL", "postgres://hexu:hexu@localhost:15432/hexu?sslmode=disable"),
		DBMaxConns:                clampDBMaxConns(integer("HEXU_DB_MAX_CONNS", 16)),
		SecretKey:                 []byte(env("HEXU_SECRET_KEY", "")),
		BootstrapEmail:            env("HEXU_BOOTSTRAP_EMAIL", "admin@hexu.local"),
		BootstrapPass:             env("HEXU_BOOTSTRAP_PASSWORD", devDefaultBootstrapPassword),
		BootstrapOrg:              env("HEXU_BOOTSTRAP_ORG", "hexu"),
		PublicBaseURL:             strings.TrimRight(env("HEXU_PUBLIC_URL", "http://localhost:18080"), "/"),
		AllowedOrigins:            splitList(env("HEXU_ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:18080")),
		GitHubAPIURL:              env("HEXU_GITHUB_API_URL", "https://api.github.com"),
		GitLabBaseURL:             strings.TrimRight(strings.TrimSpace(env("HEXU_GITLAB_URL", "https://gitlab.com")), "/"),
		GitLabClientID:            strings.TrimSpace(env("HEXU_GITLAB_CLIENT_ID", "")),
		GitLabClientSecret:        strings.TrimSpace(env("HEXU_GITLAB_CLIENT_SECRET", "")),
		GiteaBaseURL:              strings.TrimRight(strings.TrimSpace(env("HEXU_GITEA_URL", "")), "/"),
		GiteaClientID:             strings.TrimSpace(env("HEXU_GITEA_CLIENT_ID", "")),
		GiteaClientSecret:         strings.TrimSpace(env("HEXU_GITEA_CLIENT_SECRET", "")),
		ForgejoBaseURL:            strings.TrimRight(strings.TrimSpace(env("HEXU_FORGEJO_URL", "")), "/"),
		ForgejoClientID:           strings.TrimSpace(env("HEXU_FORGEJO_CLIENT_ID", "")),
		ForgejoClientSecret:       strings.TrimSpace(env("HEXU_FORGEJO_CLIENT_SECRET", "")),
		SessionTTL:                duration("HEXU_SESSION_TTL", 14*24*time.Hour),
		JobPollInterval:           duration("HEXU_JOB_POLL_INTERVAL", 2*time.Second),
		SIEMFlushInterval:         duration("HEXU_SIEM_FLUSH_INTERVAL", 5*time.Minute),
		WebDir:                    env("HEXU_WEB_DIR", ""),
		ManifestMaxBytes:          int64(integer("HEXU_MANIFEST_MAX_BYTES", 4*1024*1024)),
		ArtifactStorage:           strings.ToLower(strings.TrimSpace(env("HEXU_ARTIFACT_STORAGE", "control-plane"))),
		ArtifactS3Endpoint:        strings.TrimSpace(env("HEXU_ARTIFACT_S3_ENDPOINT", "")),
		ArtifactS3Bucket:          strings.TrimSpace(env("HEXU_ARTIFACT_S3_BUCKET", "")),
		ArtifactS3Region:          strings.TrimSpace(env("HEXU_ARTIFACT_S3_REGION", "us-east-1")),
		ArtifactS3AccessKeyID:     strings.TrimSpace(env("HEXU_ARTIFACT_S3_ACCESS_KEY_ID", "")),
		ArtifactS3SecretAccessKey: strings.TrimSpace(env("HEXU_ARTIFACT_S3_SECRET_ACCESS_KEY", "")),
		ArtifactS3SessionToken:    strings.TrimSpace(env("HEXU_ARTIFACT_S3_SESSION_TOKEN", "")),
		ArtifactS3KeyPrefix:       strings.TrimSpace(env("HEXU_ARTIFACT_S3_KEY_PREFIX", "")),
		ArtifactS3PathStyle:       true,
		ArtifactS3Timeout:         30 * time.Second,
		IntelKEVURL:               env("HEXU_INTEL_KEV_URL", ""),
		IntelEPSSURL:              env("HEXU_INTEL_EPSS_URL", ""),
		IntelOSVURL:               env("HEXU_INTEL_OSV_URL", ""),
		IntelGHSAURL:              env("HEXU_INTEL_GHSA_URL", ""),
		IntelGHSAToken:            env("HEXU_INTEL_GHSA_TOKEN", ""),
		IntelNVDURL:               env("HEXU_INTEL_NVD_URL", ""),
		IntelNVDAPIKey:            env("HEXU_INTEL_NVD_API_KEY", ""),
		IntelRustSecURL:           env("HEXU_INTEL_RUSTSEC_URL", ""),
		IntelGoVulnDBURL:          env("HEXU_INTEL_GOVULNDB_URL", ""),
		IntelOpenSSFMaliciousURL:  env("HEXU_INTEL_OPENSSF_MALICIOUS_URL", ""),
		IntelPyPAURL:              env("HEXU_INTEL_PYPA_URL", ""),
		IntelResearchURL:          env("HEXU_INTEL_RESEARCH_URL", ""),
		IntelResearchToken:        env("HEXU_INTEL_RESEARCH_TOKEN", ""),
		OSVBaseURL:                strings.TrimRight(strings.TrimSpace(env("HEXU_OSV_URL", "https://api.osv.dev")), "/"),
		AutoSyncIntelligence:      strings.EqualFold(strings.TrimSpace(env("HEXU_ENV", "development")), "production"),
		MetricsToken:              env("HEXU_METRICS_TOKEN", ""),
		InstanceID:                strings.TrimSpace(env("HEXU_INSTANCE_ID", defaultInstanceID())),
		Region:                    strings.ToLower(strings.TrimSpace(env("HEXU_REGION", ""))),
		JobConcurrency:            2,
		JobLeaseTTL:               2 * time.Minute,
		SchedulerLeaseTTL:         15 * time.Second,
		WorkerStaleAfter:          90 * time.Second,
		OTELServiceName:           env("OTEL_SERVICE_NAME", "hexu-api"),
		OTELEndpoint:              env("OTEL_EXPORTER_OTLP_ENDPOINT", ""),
		OTELTracesEndpoint:        env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", ""),
		OTELProtocol:              strings.ToLower(strings.TrimSpace(env("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"))),
		OTELHeaders:               env("OTEL_EXPORTER_OTLP_HEADERS", ""),
		OTELSampleRatio:           1.0,
		OTELFlushInterval:         duration("HEXU_OTEL_FLUSH_INTERVAL", 5*time.Second),
		SentryDSN:                 strings.TrimSpace(env("SENTRY_DSN", "")),
		SentryConnectOrigin:       strings.TrimSpace(env("HEXU_SENTRY_CONNECT_ORIGIN", "")),
	}
	if rawRatio := strings.TrimSpace(env("HEXU_OTEL_SAMPLE_RATIO", env("OTEL_TRACES_SAMPLER_ARG", ""))); rawRatio != "" {
		parsed, err := strconv.ParseFloat(rawRatio, 64)
		if err != nil || parsed < 0 || parsed > 1 {
			return nil, fmt.Errorf("OTEL sample ratio %q must be a float between 0.0 and 1.0", rawRatio)
		}
		cfg.OTELSampleRatio = parsed
	}
	if cfg.OTELProtocol != "http/protobuf" && cfg.OTELProtocol != "http/json" {
		return nil, fmt.Errorf("OTEL_EXPORTER_OTLP_PROTOCOL %q must be http/protobuf or http/json", cfg.OTELProtocol)
	}
	if cfg.OTELFlushInterval < 200*time.Millisecond || cfg.OTELFlushInterval > 60*time.Second {
		return nil, fmt.Errorf("HEXU_OTEL_FLUSH_INTERVAL must be between 200ms and 60s")
	}
	if len(cfg.SecretKey) != 32 {
		if cfg.Env == "development" {
			cfg.SecretKey = []byte(devDefaultSecretKey)
		} else {
			return nil, fmt.Errorf("HEXU_SECRET_KEY must be exactly 32 bytes (AES-256)")
		}
	}
	if cfg.Env != "development" && string(cfg.SecretKey) == devDefaultSecretKey {
		return nil, fmt.Errorf("HEXU_SECRET_KEY must not use the development default outside development")
	}
	if len(cfg.BootstrapPass) < 8 {
		return nil, fmt.Errorf("HEXU_BOOTSTRAP_PASSWORD must be at least 8 characters")
	}
	if cfg.Env != "development" && (cfg.BootstrapPass == devDefaultBootstrapPassword || len(cfg.BootstrapPass) < 12) {
		return nil, fmt.Errorf("HEXU_BOOTSTRAP_PASSWORD must be at least 12 characters and not the development default outside development")
	}
	if _, explicit := os.LookupEnv("HEXU_ALLOWED_ORIGINS"); !explicit && cfg.Env != "development" {
		if u, err := url.Parse(cfg.PublicBaseURL); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			cfg.AllowedOrigins = []string{strings.ToLower(u.Scheme) + "://" + u.Host}
		} else {
			cfg.AllowedOrigins = nil
		}
	}
	if cfg.ManifestMaxBytes < 16*1024 || cfg.ManifestMaxBytes > 8*1024*1024 {
		return nil, fmt.Errorf("HEXU_MANIFEST_MAX_BYTES must be between 16 KiB and 8 MiB")
	}
	if cfg.ArtifactStorage != "control-plane" && cfg.ArtifactStorage != "object-store" {
		return nil, fmt.Errorf("HEXU_ARTIFACT_STORAGE %q must be control-plane or object-store", cfg.ArtifactStorage)
	}
	if rawAuto := strings.TrimSpace(os.Getenv("HEXU_AUTO_SYNC_INTELLIGENCE")); rawAuto != "" {
		parsed, err := strconv.ParseBool(rawAuto)
		if err != nil {
			return nil, fmt.Errorf("HEXU_AUTO_SYNC_INTELLIGENCE %q must be a boolean", rawAuto)
		}
		cfg.AutoSyncIntelligence = parsed
	}
	if cfg.ArtifactStorage == "control-plane" {
		cfg.ArtifactDir = env("HEXU_ARTIFACT_DIR", "./data/artifacts")
		if strings.TrimSpace(cfg.ArtifactDir) == "" || strings.Contains(cfg.ArtifactDir, "\x00") {
			return nil, fmt.Errorf("HEXU_ARTIFACT_DIR must be a non-empty local directory path")
		}
	} else {
		cfg.ArtifactDir = os.Getenv("HEXU_ARTIFACT_DIR")
		if strings.Contains(cfg.ArtifactDir, "\x00") {
			return nil, fmt.Errorf("HEXU_ARTIFACT_DIR must not contain NUL bytes")
		}
	}
	if rawPathStyle := strings.TrimSpace(os.Getenv("HEXU_ARTIFACT_S3_PATH_STYLE")); rawPathStyle != "" {
		b, err := strconv.ParseBool(rawPathStyle)
		if err != nil {
			return nil, fmt.Errorf("HEXU_ARTIFACT_S3_PATH_STYLE %q must be a boolean", rawPathStyle)
		}
		cfg.ArtifactS3PathStyle = b
	}
	if rawInsecure := strings.TrimSpace(os.Getenv("HEXU_ARTIFACT_S3_ALLOW_INSECURE_HTTP")); rawInsecure != "" {
		b, err := strconv.ParseBool(rawInsecure)
		if err != nil {
			return nil, fmt.Errorf("HEXU_ARTIFACT_S3_ALLOW_INSECURE_HTTP %q must be a boolean", rawInsecure)
		}
		cfg.ArtifactS3AllowInsecureHTTP = b
	}
	if rawTimeout := strings.TrimSpace(os.Getenv("HEXU_ARTIFACT_S3_REQUEST_TIMEOUT")); rawTimeout != "" {
		d, err := time.ParseDuration(rawTimeout)
		if err != nil {
			return nil, fmt.Errorf("HEXU_ARTIFACT_S3_REQUEST_TIMEOUT %q must be a valid duration", rawTimeout)
		}
		cfg.ArtifactS3Timeout = d
	}
	s3Configured := cfg.ArtifactStorage == "object-store" || cfg.ArtifactS3Bucket != "" || cfg.ArtifactS3Endpoint != ""
	if s3Configured {
		if err := validateS3Settings(cfg); err != nil {
			return nil, err
		}
	}
	if err := validateHASettings(cfg); err != nil {
		return nil, err
	}
	if err := loadOSVMirrorSettings(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// loadOSVMirrorSettings reads the opt-in local OSV mirror. An empty
// HEXU_OSV_MIRROR_ECOSYSTEMS leaves it off.
func loadOSVMirrorSettings(cfg *Config) error {
	ecosystems, err := osvmirror.ParseEcosystems(os.Getenv("HEXU_OSV_MIRROR_ECOSYSTEMS"))
	if err != nil {
		return fmt.Errorf("HEXU_OSV_MIRROR_ECOSYSTEMS: %w", err)
	}
	cfg.OSVMirrorEcosystems = ecosystems
	cfg.OSVMirrorURL = strings.TrimRight(strings.TrimSpace(env("HEXU_OSV_MIRROR_URL", osvmirror.DefaultURL)), "/")
	cfg.OSVMirrorInterval = time.Hour
	cfg.OSVMirrorFullRefresh = 7 * 24 * time.Hour
	for _, d := range []struct {
		key      string
		into     *time.Duration
		min, max time.Duration
		bounds   string
	}{
		{"HEXU_OSV_MIRROR_INTERVAL", &cfg.OSVMirrorInterval, 5 * time.Minute, 24 * time.Hour, "5m and 24h"},
		{"HEXU_OSV_MIRROR_FULL_REFRESH", &cfg.OSVMirrorFullRefresh, 24 * time.Hour, 30 * 24 * time.Hour, "24h and 720h"},
	} {
		if raw := strings.TrimSpace(os.Getenv(d.key)); raw != "" {
			parsed, err := time.ParseDuration(raw)
			if err != nil {
				return fmt.Errorf("%s %q must be a valid duration", d.key, raw)
			}
			*d.into = parsed
		}
		if *d.into < d.min || *d.into > d.max {
			return fmt.Errorf("%s must be between %s", d.key, d.bounds)
		}
	}
	return nil
}

func defaultInstanceID() string {
	host, err := os.Hostname()
	if err != nil {
		host = "hexu"
	}
	cleaned := make([]byte, 0, len(host))
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			cleaned = append(cleaned, c)
		}
	}
	prefix := strings.Trim(string(cleaned), "._-")
	if prefix == "" {
		prefix = "hexu"
	}
	if len(prefix) > 64 {
		prefix = prefix[:64]
	}
	return prefix + "-" + uuid.NewString()[:8]
}

func validateHASettings(cfg *Config) error {
	if !instanceIDPattern.MatchString(cfg.InstanceID) {
		return fmt.Errorf("HEXU_INSTANCE_ID %q must be 2-96 alphanumeric, dot, underscore, or hyphen characters", cfg.InstanceID)
	}
	if cfg.Region != "" && !s3RegionPattern.MatchString(cfg.Region) {
		return fmt.Errorf("HEXU_REGION %q must be a valid lowercase region slug", cfg.Region)
	}
	if raw := strings.TrimSpace(os.Getenv("HEXU_JOB_CONCURRENCY")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return fmt.Errorf("HEXU_JOB_CONCURRENCY %q must be an integer", raw)
		}
		cfg.JobConcurrency = n
	}
	if cfg.JobConcurrency < 1 || cfg.JobConcurrency > 32 {
		return fmt.Errorf("HEXU_JOB_CONCURRENCY must be between 1 and 32")
	}
	if raw := strings.TrimSpace(os.Getenv("HEXU_JOB_LEASE_TTL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("HEXU_JOB_LEASE_TTL %q must be a valid duration", raw)
		}
		cfg.JobLeaseTTL = d
	}
	if cfg.JobLeaseTTL < 10*time.Second || cfg.JobLeaseTTL > 30*time.Minute {
		return fmt.Errorf("HEXU_JOB_LEASE_TTL must be between 10s and 30m")
	}
	if raw := strings.TrimSpace(os.Getenv("HEXU_SCHEDULER_LEASE_TTL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("HEXU_SCHEDULER_LEASE_TTL %q must be a valid duration", raw)
		}
		cfg.SchedulerLeaseTTL = d
	}
	if cfg.SchedulerLeaseTTL < 3*time.Second || cfg.SchedulerLeaseTTL > 5*time.Minute {
		return fmt.Errorf("HEXU_SCHEDULER_LEASE_TTL must be between 3s and 5m")
	}
	if raw := strings.TrimSpace(os.Getenv("HEXU_WORKER_STALE_AFTER")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil {
			return fmt.Errorf("HEXU_WORKER_STALE_AFTER %q must be a valid duration", raw)
		}
		cfg.WorkerStaleAfter = d
	}
	if cfg.WorkerStaleAfter < 15*time.Second || cfg.WorkerStaleAfter > 30*time.Minute {
		return fmt.Errorf("HEXU_WORKER_STALE_AFTER must be between 15s and 30m")
	}
	return nil
}

func validateS3Settings(cfg *Config) error {
	if cfg.ArtifactS3Endpoint == "" {
		return fmt.Errorf("HEXU_ARTIFACT_S3_ENDPOINT is required when object-store storage is enabled")
	}
	u, err := url.Parse(cfg.ArtifactS3Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("HEXU_ARTIFACT_S3_ENDPOINT %q must be a valid http(s) URL without userinfo, query, or fragment", cfg.ArtifactS3Endpoint)
	}
	if u.Scheme == "http" && cfg.Env != "development" && !cfg.ArtifactS3AllowInsecureHTTP {
		return fmt.Errorf("HEXU_ARTIFACT_S3_ENDPOINT %q must use https outside development unless HEXU_ARTIFACT_S3_ALLOW_INSECURE_HTTP=true", cfg.ArtifactS3Endpoint)
	}
	if !s3BucketPattern.MatchString(cfg.ArtifactS3Bucket) || strings.Contains(cfg.ArtifactS3Bucket, "..") || strings.Contains(cfg.ArtifactS3Bucket, ".-") || strings.Contains(cfg.ArtifactS3Bucket, "-.") {
		return fmt.Errorf("HEXU_ARTIFACT_S3_BUCKET %q is invalid", cfg.ArtifactS3Bucket)
	}
	if !s3RegionPattern.MatchString(cfg.ArtifactS3Region) {
		return fmt.Errorf("HEXU_ARTIFACT_S3_REGION %q is invalid", cfg.ArtifactS3Region)
	}
	if cfg.ArtifactS3AccessKeyID == "" {
		return fmt.Errorf("HEXU_ARTIFACT_S3_ACCESS_KEY_ID is required when object-store storage is enabled")
	}
	if cfg.ArtifactS3SecretAccessKey == "" {
		return fmt.Errorf("HEXU_ARTIFACT_S3_SECRET_ACCESS_KEY is required when object-store storage is enabled")
	}
	if cfg.ArtifactS3Timeout < 2*time.Second || cfg.ArtifactS3Timeout > 5*time.Minute {
		return fmt.Errorf("HEXU_ARTIFACT_S3_REQUEST_TIMEOUT must be between 2s and 5m")
	}
	return nil
}

// clampDBMaxConns bounds HEXU_DB_MAX_CONNS to 4..64 (default 16).
func clampDBMaxConns(n int) int {
	if n < 4 {
		return 4
	}
	if n > 64 {
		return 64
	}
	return n
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func duration(key string, def time.Duration) time.Duration {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func splitList(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func integer(key string, def int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
