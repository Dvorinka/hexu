package config

import (
	"testing"
	"time"
)

func TestLoadArtifactDefaults(t *testing.T) {
	t.Setenv("HEXU_ENV", "development")
	t.Setenv("HEXU_ARTIFACT_STORAGE", "")
	t.Setenv("HEXU_ARTIFACT_DIR", "")
	t.Setenv("HEXU_ARTIFACT_S3_ENDPOINT", "")
	t.Setenv("HEXU_ARTIFACT_S3_BUCKET", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.ArtifactStorage != "control-plane" {
		t.Fatalf("ArtifactStorage = %q, want control-plane", cfg.ArtifactStorage)
	}
	if cfg.ArtifactDir != "./data/artifacts" {
		t.Fatalf("ArtifactDir = %q, want ./data/artifacts", cfg.ArtifactDir)
	}
	if !cfg.ArtifactS3PathStyle || cfg.ArtifactS3Region != "us-east-1" || cfg.ArtifactS3Timeout != 30*time.Second {
		t.Fatalf("unexpected S3 defaults: pathStyle=%v region=%q timeout=%s", cfg.ArtifactS3PathStyle, cfg.ArtifactS3Region, cfg.ArtifactS3Timeout)
	}
}

func TestLoadObjectStoreConfigAndValidation(t *testing.T) {
	setBaseObjectStore := func(t *testing.T) {
		t.Helper()
		t.Setenv("HEXU_ENV", "production")
		t.Setenv("HEXU_SECRET_KEY", "prod-only-secret-key-32-bytes!!!")
		t.Setenv("HEXU_BOOTSTRAP_PASSWORD", "super-strong-pass-123")
		t.Setenv("HEXU_ARTIFACT_STORAGE", "object-store")
		t.Setenv("HEXU_ARTIFACT_DIR", "")
		t.Setenv("HEXU_ARTIFACT_S3_ENDPOINT", "https://s3.example.com")
		t.Setenv("HEXU_ARTIFACT_S3_BUCKET", "hexu-prod-artifacts")
		t.Setenv("HEXU_ARTIFACT_S3_REGION", "eu-central-1")
		t.Setenv("HEXU_ARTIFACT_S3_ACCESS_KEY_ID", "AKIATEST")
		t.Setenv("HEXU_ARTIFACT_S3_SECRET_ACCESS_KEY", "secret-test-key")
		t.Setenv("HEXU_ARTIFACT_S3_PATH_STYLE", "false")
		t.Setenv("HEXU_ARTIFACT_S3_ALLOW_INSECURE_HTTP", "false")
		t.Setenv("HEXU_ARTIFACT_S3_REQUEST_TIMEOUT", "45s")
	}

	t.Run("stateless object-store production succeeds with empty ArtifactDir", func(t *testing.T) {
		setBaseObjectStore(t)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load object-store: %v", err)
		}
		if cfg.ArtifactDir != "" {
			t.Fatalf("ArtifactDir = %q, want empty when unset for object-store", cfg.ArtifactDir)
		}
		if cfg.ArtifactS3PathStyle || cfg.ArtifactS3Timeout != 45*time.Second || cfg.ArtifactS3Region != "eu-central-1" {
			t.Fatalf("unexpected parsed config: %+v", cfg)
		}
	})

	t.Run("production rejects http endpoint unless explicitly allowed", func(t *testing.T) {
		setBaseObjectStore(t)
		t.Setenv("HEXU_ARTIFACT_S3_ENDPOINT", "http://minio.internal:9000")
		if _, err := Load(); err == nil {
			t.Fatal("expected http endpoint in production to fail closed")
		}
		t.Setenv("HEXU_ARTIFACT_S3_ALLOW_INSECURE_HTTP", "true")
		if _, err := Load(); err != nil {
			t.Fatalf("expected explicit allow insecure http to succeed: %v", err)
		}
	})

	t.Run("rejects missing S3 fields, invalid storage, bool, and timeout", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			key  string
			val  string
		}{
			{"invalid storage", "HEXU_ARTIFACT_STORAGE", "nfs"},
			{"missing endpoint", "HEXU_ARTIFACT_S3_ENDPOINT", ""},
			{"invalid bucket", "HEXU_ARTIFACT_S3_BUCKET", "BAD_BUCKET"},
			{"invalid region", "HEXU_ARTIFACT_S3_REGION", "US_EAST"},
			{"missing access key", "HEXU_ARTIFACT_S3_ACCESS_KEY_ID", ""},
			{"missing secret key", "HEXU_ARTIFACT_S3_SECRET_ACCESS_KEY", ""},
			{"invalid bool", "HEXU_ARTIFACT_S3_PATH_STYLE", "notabool"},
			{"out of range timeout", "HEXU_ARTIFACT_S3_REQUEST_TIMEOUT", "500ms"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				setBaseObjectStore(t)
				t.Setenv(tc.key, tc.val)
				if _, err := Load(); err == nil {
					t.Fatalf("%s: expected Load() error", tc.name)
				}
			})
		}
	})
}

func TestLoadHASchedulingConfigAndValidation(t *testing.T) {
	t.Setenv("HEXU_ENV", "development")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load HA defaults: %v", err)
	}
	if cfg.InstanceID == "" || cfg.JobConcurrency != 2 || cfg.JobLeaseTTL != 2*time.Minute || cfg.SchedulerLeaseTTL != 15*time.Second || cfg.WorkerStaleAfter != 90*time.Second {
		t.Fatalf("unexpected HA defaults: %+v", cfg)
	}

	t.Setenv("HEXU_INSTANCE_ID", "api-eu-1")
	t.Setenv("HEXU_REGION", "eu-west-1")
	t.Setenv("HEXU_JOB_CONCURRENCY", "4")
	t.Setenv("HEXU_JOB_LEASE_TTL", "90s")
	t.Setenv("HEXU_SCHEDULER_LEASE_TTL", "5s")
	t.Setenv("HEXU_WORKER_STALE_AFTER", "45s")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load custom HA settings: %v", err)
	}
	if cfg.InstanceID != "api-eu-1" || cfg.Region != "eu-west-1" || cfg.JobConcurrency != 4 || cfg.JobLeaseTTL != 90*time.Second || cfg.SchedulerLeaseTTL != 5*time.Second || cfg.WorkerStaleAfter != 45*time.Second {
		t.Fatalf("unexpected custom HA settings: %+v", cfg)
	}

	for _, tc := range []struct {
		name string
		key  string
		val  string
	}{
		{"invalid instance id", "HEXU_INSTANCE_ID", "bad id with spaces"},
		{"invalid region", "HEXU_REGION", "US_EAST_1"},
		{"zero job concurrency", "HEXU_JOB_CONCURRENCY", "0"},
		{"excessive job concurrency", "HEXU_JOB_CONCURRENCY", "99"},
		{"short job lease ttl", "HEXU_JOB_LEASE_TTL", "2s"},
		{"short scheduler lease ttl", "HEXU_SCHEDULER_LEASE_TTL", "1s"},
		{"short worker stale after", "HEXU_WORKER_STALE_AFTER", "5s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HEXU_ENV", "development")
			t.Setenv(tc.key, tc.val)
			if _, err := Load(); err == nil {
				t.Fatalf("%s: expected Load() error", tc.name)
			}
		})
	}
}

func TestProductionRejectsDevDefaultsAndShortBootstrapPassword(t *testing.T) {
	t.Run("rejects dev secret key in production", func(t *testing.T) {
		t.Setenv("HEXU_ENV", "production")
		t.Setenv("HEXU_SECRET_KEY", devDefaultSecretKey)
		t.Setenv("HEXU_BOOTSTRAP_PASSWORD", "super-strong-pass-123")
		if _, err := Load(); err == nil {
			t.Fatal("expected production to reject dev default secret key")
		}
	})
	t.Run("rejects dev bootstrap password in production", func(t *testing.T) {
		t.Setenv("HEXU_ENV", "production")
		t.Setenv("HEXU_SECRET_KEY", "prod-only-secret-key-32-bytes!!!")
		t.Setenv("HEXU_BOOTSTRAP_PASSWORD", devDefaultBootstrapPassword)
		if _, err := Load(); err == nil {
			t.Fatal("expected production to reject dev default bootstrap password")
		}
	})
	t.Run("rejects short bootstrap password in production", func(t *testing.T) {
		t.Setenv("HEXU_ENV", "production")
		t.Setenv("HEXU_SECRET_KEY", "prod-only-secret-key-32-bytes!!!")
		t.Setenv("HEXU_BOOTSTRAP_PASSWORD", "shortpw1")
		if _, err := Load(); err == nil {
			t.Fatal("expected production to reject 8-char bootstrap password")
		}
	})
	t.Run("accepts valid non-default secret and 12+ char bootstrap password in production", func(t *testing.T) {
		t.Setenv("HEXU_ENV", "production")
		t.Setenv("HEXU_SECRET_KEY", "prod-only-secret-key-32-bytes!!!")
		t.Setenv("HEXU_BOOTSTRAP_PASSWORD", "strong-prod-pass!")
		t.Setenv("HEXU_PUBLIC_URL", "https://hexu.tdvorak.dev/")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("expected valid production config to load: %v", err)
		}
		if len(cfg.AllowedOrigins) != 1 || cfg.AllowedOrigins[0] != "https://hexu.tdvorak.dev" {
			t.Fatalf("expected derived AllowedOrigins=[https://hexu.tdvorak.dev], got %v", cfg.AllowedOrigins)
		}
		t.Setenv("HEXU_ALLOWED_ORIGINS", "https://alt.hexu.example,https://hexu.tdvorak.dev")
		cfg, err = Load()
		if err != nil || len(cfg.AllowedOrigins) != 2 {
			t.Fatalf("expected explicit HEXU_ALLOWED_ORIGINS override, got err=%v origins=%v", err, cfg.AllowedOrigins)
		}
	})
}

func TestLoadDBMaxConnsClamped(t *testing.T) {
	t.Setenv("HEXU_ENV", "development")
	t.Setenv("HEXU_DB_MAX_CONNS", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBMaxConns != 16 {
		t.Fatalf("default DBMaxConns=%d, want 16", cfg.DBMaxConns)
	}
	for value, want := range map[string]int{"1": 4, "4": 4, "32": 32, "64": 64, "500": 64} {
		t.Setenv("HEXU_DB_MAX_CONNS", value)
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.DBMaxConns != want {
			t.Fatalf("HEXU_DB_MAX_CONNS=%s -> %d, want %d (clamped 4..64)", value, cfg.DBMaxConns, want)
		}
	}
}
