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
		t.Setenv("HEXU_SECRET_KEY", "01234567890123456789012345678901")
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
