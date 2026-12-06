package scanworker

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the worker's local configuration. The token is never hardcoded.
type Config struct {
	Server           string
	Token            string
	EnginePath       string
	SyftPath         string
	GrypePath        string
	GrypeDBDir       string
	TrivyPath        string
	TrivyDBDir       string
	SandboxPath      string
	IsolationBackend string
	WorkDir          string
	PollInterval     time.Duration
	Concurrency      int
	Once             bool
}

type fileConfig struct {
	Server string `json:"server"`
	Token  string `json:"token"`
}

func defaultConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "hexu-scan-worker", "config.json")
}

// LoadConfig reads environment first and optionally a mode-0600 JSON config.
func LoadConfig() (Config, error) {
	home, _ := os.UserHomeDir()
	cfg := Config{
		Server:           env("HEXU_SCAN_WORKER_SERVER", "http://localhost:18080"),
		Token:            os.Getenv("HEXU_SCAN_WORKER_TOKEN"),
		EnginePath:       env("HEXU_SCAN_WORKER_OSV_SCANNER", "osv-scanner"),
		SyftPath:         env("HEXU_SCAN_WORKER_SYFT", "syft"),
		GrypePath:        env("HEXU_SCAN_WORKER_GRYPE", "grype"),
		GrypeDBDir:       env("HEXU_SCAN_WORKER_GRYPE_DB_DIR", ""),
		TrivyPath:        env("HEXU_SCAN_WORKER_TRIVY", "trivy"),
		TrivyDBDir:       env("HEXU_SCAN_WORKER_TRIVY_DB_DIR", ""),
		SandboxPath:      os.Getenv("HEXU_SCAN_WORKER_SANDBOX"),
		IsolationBackend: env("HEXU_SCAN_WORKER_ISOLATION_BACKEND", "bubblewrap"),
		WorkDir:          env("HEXU_SCAN_WORKER_WORK_DIR", filepath.Join(home, ".cache", "hexu-scan-worker")),
		PollInterval:     durationEnv("HEXU_SCAN_WORKER_POLL_INTERVAL", 5*time.Second),
		Concurrency:      1,
		Once:             boolEnv("HEXU_SCAN_WORKER_ONCE"),
	}
	if rawConc := strings.TrimSpace(os.Getenv("HEXU_SCAN_WORKER_CONCURRENCY")); rawConc != "" {
		parsed, parseErr := strconv.Atoi(rawConc)
		if parseErr != nil {
			return Config{}, fmt.Errorf("HEXU_SCAN_WORKER_CONCURRENCY %q must be an integer", rawConc)
		}
		cfg.Concurrency = parsed
	}
	path := env("HEXU_SCAN_WORKER_CONFIG", defaultConfigPath())
	if path != "" {
		if info, err := os.Stat(path); err == nil {
			if info.Mode().Perm()&0o077 != 0 {
				return Config{}, fmt.Errorf("scan worker config %s must not be readable by group or others", path)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return Config{}, err
			}
			var file fileConfig
			if err := json.Unmarshal(data, &file); err != nil {
				return Config{}, fmt.Errorf("decode scan worker config: %w", err)
			}
			if cfg.Token == "" {
				cfg.Token = file.Token
			}
			if os.Getenv("HEXU_SCAN_WORKER_SERVER") == "" && file.Server != "" {
				cfg.Server = file.Server
			}
		} else if !os.IsNotExist(err) {
			return Config{}, err
		}
	}
	cfg.Server = strings.TrimRight(strings.TrimSpace(cfg.Server), "/")
	cfg.Token = strings.TrimSpace(cfg.Token)
	if cfg.Server == "" || strings.Contains(cfg.Server, "\x00") {
		return Config{}, fmt.Errorf("scan worker server is invalid")
	}
	if cfg.Token == "" {
		return Config{}, fmt.Errorf("scan worker token is required via HEXU_SCAN_WORKER_TOKEN or mode-0600 config")
	}
	if cfg.EnginePath == "" || strings.Contains(cfg.EnginePath, "\x00") {
		return Config{}, fmt.Errorf("osv-scanner path is invalid")
	}
	if cfg.SyftPath == "" || strings.Contains(cfg.SyftPath, "\x00") {
		return Config{}, fmt.Errorf("syft path is invalid")
	}
	if cfg.GrypePath == "" || strings.Contains(cfg.GrypePath, "\x00") {
		return Config{}, fmt.Errorf("grype path is invalid")
	}
	if strings.Contains(cfg.GrypeDBDir, "\x00") {
		return Config{}, fmt.Errorf("grype database directory is invalid")
	}
	if cfg.TrivyPath == "" || strings.Contains(cfg.TrivyPath, "\x00") {
		return Config{}, fmt.Errorf("trivy path is invalid")
	}
	if strings.Contains(cfg.TrivyDBDir, "\x00") {
		return Config{}, fmt.Errorf("trivy database directory is invalid")
	}
	if cfg.WorkDir == "" || strings.Contains(cfg.WorkDir, "\x00") {
		return Config{}, fmt.Errorf("scan worker work directory is invalid")
	}
	if cfg.PollInterval < time.Second || cfg.PollInterval > time.Minute {
		return Config{}, fmt.Errorf("scan worker poll interval must be between 1s and 60s")
	}
	if cfg.Concurrency < 1 || cfg.Concurrency > 16 {
		return Config{}, fmt.Errorf("HEXU_SCAN_WORKER_CONCURRENCY must be between 1 and 16")
	}
	if cfg.IsolationBackend != "development" && cfg.IsolationBackend != "bubblewrap" {
		return Config{}, fmt.Errorf("scan worker isolation backend must be development or bubblewrap")
	}
	if strings.Contains(cfg.SandboxPath, "\x00") {
		return Config{}, fmt.Errorf("sandbox supervisor path is invalid")
	}
	return cfg, nil
}

func env(key, def string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return def
}

func durationEnv(key string, def time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		if parsed, err := time.ParseDuration(value); err == nil {
			return parsed
		}
	}
	return def
}

func boolEnv(key string) bool {
	value := strings.ToLower(os.Getenv(key))
	return value == "1" || value == "true" || value == "yes"
}
