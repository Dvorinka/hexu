// Package config loads TORQ runtime configuration from the environment.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the control-plane configuration.
type Config struct {
	Env              string
	HTTPAddr         string
	DatabaseURL      string
	SecretKey        []byte
	BootstrapEmail   string
	BootstrapPass    string
	BootstrapOrg     string
	PublicBaseURL    string
	AllowedOrigins   []string
	GitHubAPIURL     string
	SessionTTL       time.Duration
	JobPollInterval  time.Duration
	WebDir           string
	ManifestMaxBytes int64
	ArtifactDir      string
}

// Load reads and validates configuration. Development receives explicit
// non-production defaults; production must supply real secrets.
func Load() (*Config, error) {
	cfg := &Config{
		Env:              env("TORQ_ENV", "development"),
		HTTPAddr:         env("TORQ_HTTP_ADDR", ":18080"),
		DatabaseURL:      env("TORQ_DATABASE_URL", "postgres://torq:torq@localhost:15432/torq?sslmode=disable"),
		SecretKey:        []byte(env("TORQ_SECRET_KEY", "")),
		BootstrapEmail:   env("TORQ_BOOTSTRAP_EMAIL", "admin@torq.local"),
		BootstrapPass:    env("TORQ_BOOTSTRAP_PASSWORD", "torq-admin-password"),
		BootstrapOrg:     env("TORQ_BOOTSTRAP_ORG", "torq"),
		PublicBaseURL:    strings.TrimRight(env("TORQ_PUBLIC_URL", "http://localhost:18080"), "/"),
		AllowedOrigins:   splitList(env("TORQ_ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:18080")),
		GitHubAPIURL:     env("TORQ_GITHUB_API_URL", "https://api.github.com"),
		SessionTTL:       duration("TORQ_SESSION_TTL", 14*24*time.Hour),
		JobPollInterval:  duration("TORQ_JOB_POLL_INTERVAL", 2*time.Second),
		WebDir:           env("TORQ_WEB_DIR", ""),
		ManifestMaxBytes: int64(integer("TORQ_MANIFEST_MAX_BYTES", 4*1024*1024)),
		ArtifactDir:      env("TORQ_ARTIFACT_DIR", "./data/artifacts"),
	}
	if len(cfg.SecretKey) != 32 {
		if cfg.Env == "development" {
			cfg.SecretKey = []byte("01234567890123456789012345678901")
		} else {
			return nil, fmt.Errorf("TORQ_SECRET_KEY must be exactly 32 bytes (AES-256)")
		}
	}
	if len(cfg.BootstrapPass) < 8 {
		return nil, fmt.Errorf("TORQ_BOOTSTRAP_PASSWORD must be at least 8 characters")
	}
	if cfg.ManifestMaxBytes < 16*1024 || cfg.ManifestMaxBytes > 8*1024*1024 {
		return nil, fmt.Errorf("TORQ_MANIFEST_MAX_BYTES must be between 16 KiB and 8 MiB")
	}
	if strings.TrimSpace(cfg.ArtifactDir) == "" || strings.Contains(cfg.ArtifactDir, "\x00") {
		return nil, fmt.Errorf("TORQ_ARTIFACT_DIR must be a non-empty local directory path")
	}
	return cfg, nil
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
