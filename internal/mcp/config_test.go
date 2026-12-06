package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func clearConfigEnv(t *testing.T) {
	t.Helper()
	t.Setenv("HEXU_SERVER", "")
	t.Setenv("HEXU_API_TOKEN", "")
	t.Setenv("HEXU_MCP_CONFIG", "")
	t.Setenv("HEXU_MCP_ENABLE_WRITE", "")
}

func writeMCPConfig(t *testing.T, path, token string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	content := `{"server":"http://localhost:18080/","token":"` + token + `"}`
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestLoadConfigFromEnvironment(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("HEXU_SERVER", "http://localhost:18080/")
	t.Setenv("HEXU_API_TOKEN", "env-token")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Server != "http://localhost:18080" || cfg.Token != "env-token" || cfg.EnableWrite {
		t.Fatalf("unexpected config: %#v", cfg)
	}
	t.Setenv("HEXU_MCP_ENABLE_WRITE", "true")
	cfgWrite, err := LoadConfig()
	if err != nil || !cfgWrite.EnableWrite {
		t.Fatalf("expected EnableWrite=true, got (%#v, %v)", cfgWrite, err)
	}
}

func TestLoadConfigFromSecureJSONConfig(t *testing.T) {
	clearConfigEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".config", "hexu", "config.json")
	writeMCPConfig(t, path, "file-token", 0o600)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Server != "http://localhost:18080" || cfg.Token != "file-token" {
		t.Fatalf("unexpected config: %#v", cfg)
	}
}

func TestLoadConfigRejectsInsecureConfigWithoutTokenDisclosure(t *testing.T) {
	clearConfigEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	token := "very-secret-token"
	writeMCPConfig(t, path, token, 0o644)
	t.Setenv("HEXU_MCP_CONFIG", path)
	_, err := LoadConfig()
	if err == nil {
		t.Fatalf("expected insecure config error")
	}
	if !strings.Contains(err.Error(), "group or others") {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("error disclosed token: %v", err)
	}
}

func TestLoadConfigValidation(t *testing.T) {
	tests := []struct {
		name   string
		server string
		token  string
		want   string
	}{
		{"missing server", "", "token", "server is required"},
		{"bad server", "localhost:18080", "token", "absolute http or https URL"},
		{"server credentials", "https://user@example.com", "token", "without credentials"},
		{"missing token", "http://localhost:18080", "", "bearer token is required"},
		{"token whitespace", "http://localhost:18080", "bad token", "whitespace"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearConfigEnv(t)
			t.Setenv("HOME", t.TempDir())
			t.Setenv("HEXU_SERVER", tc.server)
			t.Setenv("HEXU_API_TOKEN", tc.token)
			_, err := LoadConfig()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestExplicitMissingConfigIsError(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("HEXU_MCP_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
	_, err := LoadConfig()
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("error = %v, want missing config", err)
	}
}

func TestLoadConfigFromCLIConnectSchema(t *testing.T) {
	clearConfigEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".config", "hexu", "config.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	content := `{
  "current_profile": "prod",
  "profiles": {
    "default": {"url": "http://localhost:18080", "token": "local-tok"},
    "prod": {"url": "https://hexu.tdvorak.dev/", "token": "prod-tok"}
  },
  "url": "http://localhost:18080",
  "token": "local-tok"
}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig CLI schema: %v", err)
	}
	if cfg.Server != "https://hexu.tdvorak.dev" || cfg.Token != "prod-tok" {
		t.Fatalf("unexpected CLI profile config: %#v", cfg)
	}
	t.Setenv("HEXU_PROFILE", "default")
	cfgDefault, err := LoadConfig()
	if err != nil || cfgDefault.Server != "http://localhost:18080" || cfgDefault.Token != "local-tok" {
		t.Fatalf("unexpected HEXU_PROFILE override: (%#v, %v)", cfgDefault, err)
	}
}
